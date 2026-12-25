package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vless-reality-client/internal/router"
)

type ControlRequest struct {
	Action string `json:"action"`
	Arg    string `json:"arg,omitempty"`
}

type ControlResponse struct {
	OK      bool    `json:"ok"`
	Message string  `json:"message,omitempty"`
	Status  *Status `json:"status,omitempty"`
}

type ControlServer struct {
	sockPath string
	ln       net.Listener
}

func ControlSocketPath(stateDir string) string {
	return filepath.Join(stateDir, "control.sock")
}

func StartControlServer(stateDir string, d *Daemon) (*ControlServer, error) {
	sockPath := ControlSocketPath(stateDir)
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0660)

	// If started via sudo, chown control.sock to SUDO_UID:SUDO_GID so normal user commands
	// (status / mode / node / stop) work without sudo.
	if uidStr, gidStr := os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID"); uidStr != "" && gidStr != "" {
		if uid, err1 := strconv.Atoi(uidStr); err1 == nil {
			if gid, err2 := strconv.Atoi(gidStr); err2 == nil {
				_ = os.Chown(sockPath, uid, gid)
				_ = os.Chown(stateDir, uid, gid)
			}
		}
	}

	srv := &ControlServer{sockPath: sockPath, ln: ln}
	go srv.serve(d)
	return srv, nil
}

func (s *ControlServer) Close() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	_ = os.Remove(s.sockPath)
}

func (s *ControlServer) serve(d *Daemon) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(15 * time.Second))
			line, err := bufio.NewReader(c).ReadBytes('\n')
			if err != nil {
				return
			}
			var req ControlRequest
			if err := json.Unmarshal(line, &req); err != nil {
				writeResp(c, ControlResponse{OK: false, Message: "invalid request"})
				return
			}
			resp := handleControlRequest(d, req)
			writeResp(c, resp)
		}(conn)
	}
}

func handleControlRequest(d *Daemon, req ControlRequest) ControlResponse {
	switch req.Action {
	case "status":
		st := d.Status()
		return ControlResponse{OK: true, Status: &st}

	case "stop":
		go func() {
			time.Sleep(50 * time.Millisecond)
			d.RequestStop()
		}()
		return ControlResponse{OK: true, Message: "stopping daemon"}

	case "node_list":
		nodes, active := d.Nodes()
		var b strings.Builder
		for i, n := range nodes {
			mark := " "
			if i == active {
				mark = "*"
			}
			fmt.Fprintf(&b, "%s [%d] %-22s %s (sni=%s, flow=%s)\n",
				mark, i, n.Raw.Name, n.Addr(), n.Raw.SNI, n.Raw.Flow)
		}
		return ControlResponse{OK: true, Message: strings.TrimRight(b.String(), "\n")}

	case "node_use":
		node, err := d.SelectNode(req.Arg)
		if err != nil {
			return ControlResponse{OK: false, Message: err.Error()}
		}
		return ControlResponse{OK: true, Message: fmt.Sprintf("active node: %s (%s)", node.Raw.Name, node.Addr())}

	case "mode":
		m, ok := router.ParseMode(req.Arg)
		if !ok {
			return ControlResponse{OK: false, Message: "mode must be global|rule|pac|direct"}
		}
		_ = d.SetMode(m)
		return ControlResponse{OK: true, Message: fmt.Sprintf("mode set to %s", m)}

	case "proxy":
		if err := d.SetSystemProxy(req.Arg); err != nil {
			return ControlResponse{OK: false, Message: err.Error()}
		}
		return ControlResponse{OK: true, Message: fmt.Sprintf("system proxy: %s", req.Arg)}

	case "tun":
		enable := strings.EqualFold(req.Arg, "on")
		if err := d.SetTUN(context.Background(), enable); err != nil {
			return ControlResponse{OK: false, Message: err.Error()}
		}
		return ControlResponse{OK: true, Message: fmt.Sprintf("tun: %s", req.Arg)}

	default:
		return ControlResponse{OK: false, Message: "unknown action: " + req.Action}
	}
}

func writeResp(c net.Conn, r ControlResponse) {
	b, _ := json.Marshal(r)
	b = append(b, '\n')
	_, _ = c.Write(b)
}

func SendControl(stateDir string, req ControlRequest) (*ControlResponse, error) {
	conn, err := net.DialTimeout("unix", ControlSocketPath(stateDir), 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	b, _ := json.Marshal(req)
	b = append(b, '\n')
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp ControlResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
