//go:build windows

package cores

import (
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows has no SIGTERM for console-less children; the cores hold no state worth a graceful exit.
func stopProcess(cmd *exec.Cmd) { cmd.Process.Kill() }

var (
	jobOnce sync.Once
	job     windows.Handle
)

// bindToUs puts the core into a job object that is closed (killing the cores) when we exit for any reason.
func bindToUs(cmd *exec.Cmd) {
	jobOnce.Do(func() {
		h, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
			windows.CloseHandle(h)
			return
		}
		job = h
	})
	if job == 0 || cmd.Process == nil {
		return
	}
	p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		return
	}
	windows.AssignProcessToJobObject(job, p)
	windows.CloseHandle(p)
}

// Job objects already kill our cores with us; nothing stale to look for.
func ownsProcess(pid int, cfgBase, dir string) bool { return false }
