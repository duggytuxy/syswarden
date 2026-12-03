//go:build linux

package network

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"syswarden-core/config"
	"syswarden-core/firewall"
)

const runtimeControlSocketPath = "/run/syswarden-control.sock"

type runtimeControlRequest struct {
	Version   int    `json:"version"`
	Action    string `json:"action"`
	Entry     string `json:"entry"`
	Challenge string `json:"challenge,omitempty"`
}

type runtimeControlResponse struct {
	Version      int                      `json:"version"`
	OK           bool                     `json:"ok"`
	Error        string                   `json:"error,omitempty"`
	Challenge    string                   `json:"challenge,omitempty"`
	LoadedPolicy *config.LoadedActivation `json:"loaded_policy,omitempty"`
}

type RuntimeControlServer struct {
	listener     *net.UnixListener
	socket       *coreSocketPath
	ownerUID     int
	manager      firewall.Manager
	wg           sync.WaitGroup
	closeOnce    sync.Once
	initialized  atomic.Bool
	loadedPolicy func() (config.LoadedActivation, error)
}

// StartRuntimeControlServer exposes a separate root-authenticated stream
// socket. The rsyslog datagram input can never submit operator commands.
func StartRuntimeControlServer(manager firewall.Manager) (*RuntimeControlServer, error) {
	return startRuntimeControlServerWithPolicy(runtimeControlSocketPath, 0, manager, config.LoadedActivationPolicy)
}

// MarkInitialized opens only the read-only consumption query after main has
// completed synchronous initialization. It does not attest asynchronous worker
// health, external daemon policy, or native package transaction completion.
func (server *RuntimeControlServer) MarkInitialized() {
	server.initialized.Store(true)
}

func startRuntimeControlServerAt(path string, ownerUID int, manager firewall.Manager) (*RuntimeControlServer, error) {
	return startRuntimeControlServerWithPolicy(path, ownerUID, manager, nil)
}

func startRuntimeControlServerWithPolicy(path string, ownerUID int, manager firewall.Manager, policy func() (config.LoadedActivation, error)) (*RuntimeControlServer, error) {
	if manager == nil {
		return nil, errors.New("runtime control requires a firewall manager")
	}
	socket, err := openCoreSocketPath(path, ownerUID)
	if err != nil {
		return nil, err
	}
	server := &RuntimeControlServer{socket: socket, ownerUID: ownerUID, manager: manager, loadedPolicy: policy}
	succeeded := false
	defer func() {
		if !succeeded {
			server.Stop()
		}
	}()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket.bindPath(), Net: "unix"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	server.listener = listener
	if err := socket.pinBoundNode(); err != nil {
		return nil, err
	}
	if err := os.Chmod(coreSocketFDPath(socket.node), 0600); err != nil {
		return nil, err
	}
	info, err := socket.node.Stat()
	if err != nil {
		return nil, err
	}
	if err := attestRuntimeControlSocket(info, ownerUID); err != nil {
		return nil, err
	}
	if err := socket.verify(); err != nil {
		return nil, err
	}
	server.wg.Add(1)
	go server.serve()
	succeeded = true
	return server, nil
}

func attestRuntimeControlSocket(info os.FileInfo, ownerUID int) error {
	owner, err := haFenceOwnerUID(info)
	stat, ok := info.Sys().(*syscall.Stat_t)
	if err != nil || owner != ownerUID || !ok || stat.Nlink != 1 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return fmt.Errorf("runtime control socket must be a private single-link owner-owned socket")
	}
	return nil
}

func runtimeControlPeerUID(connection *net.UnixConn) (int, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return -1, err
	}
	var credentials *syscall.Ucred
	var credentialErr error
	if err := raw.Control(func(descriptor uintptr) {
		credentials, credentialErr = syscall.GetsockoptUcred(int(descriptor), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return -1, err
	}
	if credentialErr != nil || credentials == nil {
		return -1, fmt.Errorf("runtime control peer credentials are unavailable: %v", credentialErr)
	}
	return int(credentials.Uid), nil
}

func (server *RuntimeControlServer) serve() {
	defer server.wg.Done()
	slots := make(chan struct{}, 8)
	for {
		connection, err := server.listener.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			server.wg.Add(1)
			go func() {
				defer server.wg.Done()
				defer func() { <-slots; _ = connection.Close() }()
				server.handle(connection)
			}()
		default:
			_ = connection.Close()
		}
	}
}

func (server *RuntimeControlServer) handle(connection *net.UnixConn) {
	if err := connection.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	uid, err := runtimeControlPeerUID(connection)
	if err != nil || uid != server.ownerUID {
		return
	}
	wire, err := io.ReadAll(io.LimitReader(connection, 2049))
	if err != nil || len(wire) > 2048 || len(wire) == 0 || rejectHADuplicateJSONKeys(wire) != nil {
		return
	}
	var request runtimeControlRequest
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return
	}
	if request.Version == 2 && request.Action == "loaded-policy" {
		server.handleLoadedPolicy(connection, request)
		return
	}
	if request.Version != 1 || request.Challenge != "" || !canonicalRuntimeLifecycleEntry(request.Entry) || request.Action != "unban" && request.Action != "preflight" {
		return
	}
	response := runtimeControlResponse{Version: 1}
	operation := func() error {
		if manager, ok := server.manager.(*runtimeLifecycleManager); ok {
			if request.Action == "preflight" {
				manager.mu.Lock()
				defer manager.mu.Unlock()
				model, pending, err := manager.store.load()
				if err != nil {
					return err
				}
				if pending != nil {
					return fmt.Errorf("runtime lifecycle recovery is pending")
				}
				return validateRuntimeLifecycleOverlap(model, request.Entry)
			}
			if manager.operatorUnban != nil {
				return manager.operatorUnban(request.Entry)
			}
			return manager.Unban(request.Entry)
		}
		if manager, ok := server.manager.(*haV2ReplicatedManager); ok {
			if request.Action == "preflight" {
				return manager.adapter.localMutationReadiness(manager.adapter.now())
			}
			return manager.Unban(request.Entry)
		}
		return fmt.Errorf("authoritative runtime lifecycle manager is unavailable")
	}
	if manager, ok := server.manager.(*runtimeLifecycleManager); ok {
		err = manager.withOperatorFence(operation)
	} else {
		err = operation()
	}

	response.OK = err == nil
	if err != nil {
		response.Error = err.Error()
		if len(response.Error) > 1024 {
			response.Error = "runtime operation failed; inspect the local core journal"
		}
	}
	_ = json.NewEncoder(connection).Encode(response)
}

func (server *RuntimeControlServer) Stop() {
	server.initialized.Store(false)
	server.closeOnce.Do(func() {
		if server.listener != nil {
			_ = server.listener.Close()
		}
		server.wg.Wait()
		if server.socket != nil {
			if err := server.socket.close(); err != nil {
				log.Printf("[Runtime control] Failed to retire the original control socket: %v", err)
			}
		}
	})
}
