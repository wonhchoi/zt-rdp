//go:build windows

package worker

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// Restrict Named Pipe strictly to NT AUTHORITY\SYSTEM.
	systemOnlySDDL = "D:P(A;;GA;;;SY)"

	pipeAccessDuplex       = 0x00000003
	fileFlagOverlapped     = 0x40000000
	fileFlagFirstPipeInst  = 0x00080000
	pipeTypeByte           = 0x00000000
	pipeReadModeByte       = 0x00000000
	pipeWait               = 0x00000000
	pipeRejectRemoteClient = 0x00000008
	pipeBufferSize         = 256 * 1024

	tokenSessionIDInfoClass = 12 // TokenSessionId
	seTcbName               = "SeTcbPrivilege"
	seAssignPrimaryToken    = "SeAssignPrimaryTokenPrivilege"
	seIncreaseQuota         = "SeIncreaseQuotaPrivilege"
	createNoWindow          = 0x08000000
	createUnicodeEnv        = 0x00000400
	invalidSessionID        = 0xFFFFFFFF
)

var (
	modKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	procGetNamedPipeClientPID    = modKernel32.NewProc("GetNamedPipeClientProcessId")
	procWTSGetActiveConsoleSess  = modKernel32.NewProc("WTSGetActiveConsoleSessionId")
)

func windowsSyscall1(proc, arg1 uintptr) (uintptr, uintptr, syscall.Errno) {
	return syscall.SyscallN(proc, arg1)
}

func activeConsoleSessionID() uint32 {
	r, _, _ := procWTSGetActiveConsoleSess.Call()
	return uint32(r)
}

func newPipeName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return `\\.\pipe\zt-rdp-worker-` + hex.EncodeToString(b[:]), nil
}

func createSystemOnlyNamedPipe(pipeName string) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(systemOnlySDDL)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("parse pipe SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateNamedPipe(
		namePtr,
		pipeAccessDuplex|fileFlagOverlapped|fileFlagFirstPipeInst,
		pipeTypeByte|pipeReadModeByte|pipeWait|pipeRejectRemoteClient,
		1,
		pipeBufferSize,
		pipeBufferSize,
		0,
		sa,
	)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("CreateNamedPipe %q: %w", pipeName, err)
	}
	return h, nil
}

func getNamedPipeClientPID(pipe windows.Handle) (uint32, error) {
	var pid uint32
	r1, _, callErr := procGetNamedPipeClientPID.Call(uintptr(pipe), uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 {
		return 0, fmt.Errorf("GetNamedPipeClientProcessId: %w", callErr)
	}
	return pid, nil
}

func enableTokenPrivilege(tok windows.Token, privName string) error {
	var luid windows.LUID
	p16, err := windows.UTF16PtrFromString(privName)
	if err != nil {
		return err
	}
	if err := windows.LookupPrivilegeValue(nil, p16, &luid); err != nil {
		return err
	}
	tp := windows.Tokenprivileges{
		PrivilegeCount: 1,
		Privileges: [1]windows.LUIDAndAttributes{{
			Luid:       luid,
			Attributes: windows.SE_PRIVILEGE_ENABLED,
		}},
	}
	return windows.AdjustTokenPrivileges(tok, false, &tp, uint32(unsafe.Sizeof(tp)), nil, nil)
}

func resolveSelfExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve self executable path: %w", err)
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return "", fmt.Errorf("resolve absolute executable path: %w", err)
	}
	return abs, nil
}

func spawnWorkerInSession(selfExe, pipeName string, sessionID uint32) (windows.Handle, uint32, error) {
	var procToken windows.Token
	if err := windows.OpenProcessToken(
		windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES,
		&procToken,
	); err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer procToken.Close()

	_ = enableTokenPrivilege(procToken, seTcbName)
	_ = enableTokenPrivilege(procToken, seAssignPrimaryToken)
	_ = enableTokenPrivilege(procToken, seIncreaseQuota)

	var dupToken windows.Token
	if err := windows.DuplicateTokenEx(
		procToken,
		windows.MAXIMUM_ALLOWED,
		nil,
		windows.SecurityIdentification,
		windows.TokenPrimary,
		&dupToken,
	); err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("DuplicateTokenEx: %w", err)
	}
	defer dupToken.Close()

	if err := windows.SetTokenInformation(
		dupToken,
		tokenSessionIDInfoClass,
		(*byte)(unsafe.Pointer(&sessionID)),
		uint32(unsafe.Sizeof(sessionID)),
	); err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("SetTokenInformation(TokenSessionId=%d): %w", sessionID, err)
	}

	cmdLine := fmt.Sprintf(`"%s" -worker -pipe "%s" -session %d`, selfExe, pipeName, sessionID)
	cmdPtr, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		return windows.InvalidHandle, 0, err
	}
	desktopPtr, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return windows.InvalidHandle, 0, err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(selfExe))
	if err != nil {
		return windows.InvalidHandle, 0, err
	}

	si := windows.StartupInfo{
		Cb:      uint32(unsafe.Sizeof(windows.StartupInfo{})),
		Desktop: desktopPtr,
	}
	exePtr, err := windows.UTF16PtrFromString(selfExe)
	if err != nil {
		return windows.InvalidHandle, 0, err
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(
		dupToken,
		exePtr,
		cmdPtr,
		nil,
		nil,
		false,
		createNoWindow|createUnicodeEnv,
		nil,
		dirPtr,
		&si,
		&pi,
	); err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("CreateProcessAsUserW in session %d: %w", sessionID, err)
	}
	_ = windows.CloseHandle(pi.Thread)
	return pi.Process, pi.ProcessId, nil
}
