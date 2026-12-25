//go:build windows

package worker

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	sasPolicyKeyPath    = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	sasPolicyValueName  = "SoftwareSASGeneration"
	minSASInterval      = 500 * time.Millisecond
	loadLibSearchSys32  = 0x00000800 // LOAD_LIBRARY_SEARCH_SYSTEM32
)

var (
	ErrSASRateLimited = errors.New("SAS request rate-limited")

	sasMu      sync.Mutex
	lastSASTime time.Time
)

// EnsureSoftwareSASPolicy enables SoftwareSASGeneration (bit 0 = services) if not yet configured.
func EnsureSoftwareSASPolicy() error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, sasPolicyKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open SoftwareSASGeneration policy key: %w", err)
	}
	defer k.Close()

	val, _, err := k.GetIntegerValue(sasPolicyValueName)
	if err == nil {
		if (val & 1) != 0 {
			return nil
		}
		return k.SetDWordValue(sasPolicyValueName, uint32(val|1))
	}
	if !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("read %s: %w", sasPolicyValueName, err)
	}
	return k.SetDWordValue(sasPolicyValueName, 1)
}

// TriggerSAS invokes sas.dll!SendSAS(FALSE) from Session 0 (SYSTEM), rate-limited to 500ms.
func TriggerSAS() error {
	sasMu.Lock()
	now := time.Now()
	if !lastSASTime.IsZero() && now.Sub(lastSASTime) < minSASInterval {
		sasMu.Unlock()
		return ErrSASRateLimited
	}
	lastSASTime = now
	sasMu.Unlock()

	mod, err := windows.LoadLibraryEx("sas.dll", 0, loadLibSearchSys32)
	if err != nil {
		return fmt.Errorf("load sas.dll: %w", err)
	}
	defer windows.FreeLibrary(mod)

	proc, err := windows.GetProcAddress(mod, "SendSAS")
	if err != nil {
		return fmt.Errorf("resolve SendSAS: %w", err)
	}
	// VOID WINAPI SendSAS(BOOL AsUser)
	sendSASCall(proc)
	return nil
}

func sendSASCall(proc uintptr) {
	// Call SendSAS(FALSE) directly via syscall.SyscallN.
	_, _, _ = windowsSyscall1(proc, 0)
}
