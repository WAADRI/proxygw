package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"proxygw/internal/model"
	"proxygw/internal/protocol"
)

const (
	nodeUpdatePollInterval  = 2 * time.Second
	nodeUpdateNodeTimeout   = 10 * time.Minute
	nodeUpdateNoopRetryWait = 30 * time.Second
)

// nodeUpdateManager drives rolling binary node updates. The queue lives in the
// server process, so closing the browser does not abort an update.
type nodeUpdateManager struct {
	srv *Server

	mu      sync.Mutex
	running bool
	current string
	queue   []string
}

func newNodeUpdateManager(srv *Server) *nodeUpdateManager {
	return &nodeUpdateManager{srv: srv}
}

// StartNodeUpdate queues exactly one node.
func (m *nodeUpdateManager) StartNodeUpdate(nodeID string) error {
	if m == nil {
		return errors.New("节点更新管理器未初始化")
	}
	_, err := m.start([]string{nodeID}, false)
	return err
}

// StartRollingUpdate queues a rolling update and returns how many nodes were
// accepted. A second concurrent update request is rejected.
func (m *nodeUpdateManager) StartRollingUpdate(nodeIDs []string) (int, error) {
	if m == nil {
		return 0, errors.New("节点更新管理器未初始化")
	}
	return m.start(nodeIDs, true)
}

func (m *nodeUpdateManager) start(nodeIDs []string, rolling bool) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running {
		if m.current != "" {
			return 0, fmt.Errorf("已有节点更新任务进行中（%s）", m.current)
		}
		return 0, errors.New("已有节点更新任务进行中")
	}
	seen := make(map[string]struct{}, len(nodeIDs))
	queue := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		queue = append(queue, id)
	}
	if len(queue) == 0 {
		return 0, errors.New("没有可更新的节点")
	}
	m.running = true
	m.queue = queue
	go m.run(queue, rolling)
	return len(queue), nil
}

func (m *nodeUpdateManager) run(queue []string, rolling bool) {
	defer func() {
		m.mu.Lock()
		m.running = false
		m.current = ""
		m.queue = nil
		m.mu.Unlock()
	}()
	for _, nodeID := range queue {
		m.mu.Lock()
		m.current = nodeID
		m.mu.Unlock()
		if err := m.updateOne(nodeID, rolling); err != nil {
			m.srv.logger.Error("滚动节点更新中止", "node_id", nodeID, "error", err)
			return
		}
	}
}

func (m *nodeUpdateManager) updateOne(nodeID string, rolling bool) error {
	noop, err := m.dispatchAndWait(nodeID)
	if err != nil {
		return err
	}
	if !noop {
		return nil
	}
	// Rolling updates can hit a stale "latest" response immediately after a
	// release is published. Retry the same node once; a legitimate
	// already-latest node simply reports no-op again and the queue continues.
	if !rolling {
		return nil
	}
	m.srv.logger.Info("节点已是最新，批量更新稍后重试一次",
		"event", "node.update_noop_retry", "node_id", nodeID, "delay", nodeUpdateNoopRetryWait)
	time.Sleep(nodeUpdateNoopRetryWait)
	noop, err = m.dispatchAndWait(nodeID)
	if err != nil {
		return err
	}
	if noop {
		m.srv.logger.Info("节点重试后仍是最新版本",
			"event", "node.update_up_to_date", "node_id", nodeID)
	}
	return nil
}

// dispatchAndWait sends one update command and polls until the node reports a
// terminal state. The bool result is true when the node reported "up to date"
// (including a legacy success status that made no version change), meaning no
// binary was replaced.
func (m *nodeUpdateManager) dispatchAndWait(nodeID string) (bool, error) {
	node, ok := m.srv.registry.Get(nodeID)
	if !ok {
		return false, fmt.Errorf("节点 %s 不存在", nodeID)
	}
	if !node.Online {
		return false, fmt.Errorf("节点 %s 已离线", nodeID)
	}
	if node.Runtime == "docker" || !node.UpdateCapable {
		return false, fmt.Errorf("节点 %s 不支持二进制在线更新", nodeID)
	}
	oldVersion := node.Version
	cmd := protocol.UpdateCommand{
		CommandID:  newUpdateCommandID(),
		Repository: "WAADRI/proxygw",
	}
	if err := m.srv.tunnel.UpdateNode(nodeID, cmd); err != nil {
		return false, fmt.Errorf("下发更新指令失败: %w", err)
	}
	// Clear a stale success from a previous update before polling this command.
	m.srv.registry.UpdateNodeUpdate(nodeID, protocol.UpdateStatus{
		State:          protocol.UpdateChecking,
		CurrentVersion: node.Version,
		Message:        "更新指令已下发",
		UpdatedAt:      time.Now().UnixMilli(),
	})
	m.srv.logger.Info("节点更新指令已下发", "event", "node.update_dispatched", "node_id", nodeID)
	deadline := time.Now().Add(nodeUpdateNodeTimeout)
	for time.Now().Before(deadline) {
		time.Sleep(nodeUpdatePollInterval)
		current, ok := m.srv.registry.Get(nodeID)
		if !ok || current.Update == nil {
			continue
		}
		switch current.Update.State {
		case protocol.UpdateUpToDate:
			m.srv.logger.Info("节点已是最新版本", "event", "node.update_up_to_date",
				"node_id", nodeID, "version", current.Update.CurrentVersion)
			return true, nil
		case protocol.UpdateSuccess:
			if isNoopUpdateSuccess(oldVersion, current.Update) {
				// Older nodes reported a no-op as success. Normalise the
				// panel state so it no longer looks like an upgrade.
				m.srv.registry.UpdateNodeUpdate(nodeID, protocol.UpdateStatus{
					State:          protocol.UpdateUpToDate,
					CurrentVersion: current.Update.CurrentVersion,
					TargetVersion:  current.Update.TargetVersion,
					Progress:       100,
					Message:        "已是最新版本 " + current.Update.CurrentVersion,
					UpdatedAt:      time.Now().UnixMilli(),
				})
				m.srv.logger.Info("节点已是最新版本（兼容旧版 no-op success）",
					"event", "node.update_up_to_date", "node_id", nodeID,
					"version", current.Update.CurrentVersion)
				return true, nil
			}
			m.srv.logger.Info("节点更新成功", "event", "node.update_success",
				"node_id", nodeID, "version", current.Update.CurrentVersion)
			return false, nil
		case protocol.UpdateFailed, protocol.UpdateRolledBack:
			msg := current.Update.Error
			if msg == "" {
				msg = current.Update.Message
			}
			return false, fmt.Errorf("节点 %s 更新失败: %s", nodeID, msg)
		}
	}
	return false, fmt.Errorf("节点 %s 更新超时（%s）", nodeID, nodeUpdateNodeTimeout)
}

// isNoopUpdateSuccess detects a status that claims success but whose version
// did not change. This is how nodes before UpdateUpToDate reported "already
// latest", and the panel must not label it as an upgrade.
func isNoopUpdateSuccess(oldVersion string, update *model.NodeUpdate) bool {
	if update == nil || update.State != protocol.UpdateSuccess {
		return false
	}
	if update.CurrentVersion == "" || update.CurrentVersion != update.TargetVersion {
		return false
	}
	return oldVersion == "" || update.CurrentVersion == oldVersion
}

func newUpdateCommandID() string {
	var buf [12]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("cmd-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf[:])
}

// ---- panel.NodeUpdatesAPI ----

type nodeUpdateAPIAdapter struct{ srv *Server }

func (a *nodeUpdateAPIAdapter) StartNodeUpdate(nodeID string) error {
	return a.srv.nodeUpdates.StartNodeUpdate(nodeID)
}

func (a *nodeUpdateAPIAdapter) StartRollingUpdate(nodeIDs []string) (int, error) {
	return a.srv.nodeUpdates.StartRollingUpdate(nodeIDs)
}

func (a *nodeUpdateAPIAdapter) ClearNodeUpdateStatus(nodeID string) bool {
	return a.srv.registry.ClearNodeUpdate(nodeID)
}
