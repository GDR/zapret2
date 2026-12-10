package pktws

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bol-van/zapret2/go-blockcheck/internal/config"
)

const guardTimerLua = `timer_set('exit_guard',function(name,data) io.stderr:write('exit_guard\n'); os.exit(3000); end,20000,true)`

// Instance represents a running nfqws2 child process bound to a specific queue number.
type Instance struct {
	cmd  *exec.Cmd
	done chan error
}

// Start launches nfqws2 on qnum with the given strategy args and waits until its
// NFQUEUE is active (or falls back to a short sleep if queue procfs is unavailable).
func Start(ctx context.Context, cfg *config.Config, qnum int, strategyArgs []string, extraLuaFiles []string) (*Instance, error) {
	args := []string{
		"--uid", fmt.Sprintf("%s:%s", cfg.WSUID, cfg.WSGID),
		fmt.Sprintf("--fwmark=0x%x", config.DesyncMark),
		fmt.Sprintf("--qnum=%d", qnum),
		"--lua-init=" + guardTimerLua,
		"--lua-init=@" + filepath.Join(cfg.ZapretBase, "lua", "zapret-lib.lua"),
		"--lua-init=@" + filepath.Join(cfg.ZapretBase, "lua", "zapret-antidpi.lua"),
	}
	for _, lf := range extraLuaFiles {
		if lf != "" {
			args = append(args, "--lua-init=@"+lf)
		}
	}
	args = append(args, cfg.ExtraPre...)
	args = append(args, strategyArgs...)
	args = append(args, cfg.ExtraPost...)

	cmd := exec.Command(cfg.NFQWS2, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start nfqws2: %w", err)
	}

	inst := &Instance{
		cmd:  cmd,
		done: make(chan error, 1),
	}
	go func() {
		inst.done <- cmd.Wait()
	}()

	if err := waitQueueReady(ctx, qnum, inst.done, 500*time.Millisecond); err != nil {
		inst.Kill()
		return nil, err
	}
	return inst, nil
}

// Kill terminates the nfqws2 child process and waits for it to exit.
func (i *Instance) Kill() {
	if i == nil || i.cmd == nil || i.cmd.Process == nil {
		return
	}
	_ = i.cmd.Process.Signal(syscall.SIGKILL)
	<-i.done
}
