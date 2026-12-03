//go:build windows && amd64

package tunrun

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	backendDir  = "sing-box-1.14.7"
	backendName = "sing-box.exe"
	// Extracted from GitHub's immutable SagerNet/sing-box release v1.14.7,
	// sing-box-1.14.7-windows-amd64.zip, archive SHA256:
	// 61b1041bf371c8c275fca15987419110a1a4f4fae3221d89b40c6b4b84cb9924.
	backendHash = "314ef85ceff7a847c8c44d99cbfabfb906b1c00e227655ad38b1dbbb2aa563a3"
	cronetHash  = "605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2"
	licenseHash = "bb3805862b583aee73ad6f7805ec634747a37257a637a3069857843f05ea589c"
)

func adminOwner(s *windows.SID) bool {
	if s == nil {
		return false
	}
	switch s.String() {
	case "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464":
		return true // SYSTEM, BUILTIN Administrators, TrustedInstaller
	}
	return false
}
func safeACL(h windows.Handle, volumeRoot bool) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !adminOwner(owner) {
		return errors.New("not owned by Administrators, SYSTEM or TrustedInstaller")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("null or absent file DACL")
	}
	// Conservative: do not try to interpret conditional or object-specific ACEs
	// or discount a dangerous grant merely because another ACE might deny it.
	unsafeMask := uint32(windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | 0x40 | 0x100 | 0x10 | 0x02 | 0x04)
	if volumeRoot {
		unsafeMask &^= 0x02 | 0x04
	} // can create unrelated children, not replace our locked child
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var a *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &a); err != nil {
			return err
		}
		if a.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || a.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if a.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unsupported file ACL entry")
		}
		if uint32(a.Mask)&unsafeMask != 0 && !adminOwner((*windows.SID)(unsafe.Pointer(&a.SidStart))) {
			return errors.New("a non-administrator can modify or replace this object")
		}
	}
	return nil
}

type lockedFiles struct{ files []*os.File }

func (s *lockedFiles) close() {
	for i := len(s.files) - 1; i >= 0; i-- {
		_ = s.files[i].Close()
	}
	s.files = nil
}
func (s *lockedFiles) open(path string, dir, root bool) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ)
	share := uint32(windows.FILE_SHARE_READ)
	if dir {
		access = windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES
		share |= windows.FILE_SHARE_WRITE
	}
	h, err := windows.CreateFile(p, access, share, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	file := os.NewFile(uintptr(h), path)
	defer func() {
		if file != nil {
			_ = file.Close()
		}
	}()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != dir {
		return nil, fmt.Errorf("%s: expected a native local file/directory, not a link", path)
	}
	typ, err := windows.GetFileType(h)
	if err != nil || typ != windows.FILE_TYPE_DISK {
		return nil, fmt.Errorf("%s: not a disk object", path)
	}
	if err := safeACL(h, root); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f := file
	file = nil
	s.files = append(s.files, f)
	return f, nil
}
func programFiles() (string, error) {
	p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return "", err
	}
	root := filepath.VolumeName(p)
	if len(root) != 2 || root[1] != ':' || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", errors.New("noncanonical Program Files location")
	}
	v, _ := windows.UTF16PtrFromString(root + `\`)
	if windows.GetDriveType(v) != windows.DRIVE_FIXED {
		return "", errors.New("Program Files must be on a local fixed disk")
	}
	return p, nil
}

// Hold each ancestor without FILE_SHARE_DELETE. Validate through the opened
// handle (including reparse bit/owner/ACL); do not follow user directory links.
func (s *lockedFiles) dirs(p string) error {
	parent := filepath.Dir(p)
	if parent != p {
		if err := s.dirs(parent); err != nil {
			return err
		}
	}
	_, err := s.open(p, true, parent == p)
	return err
}

// VerifyAppImage is also usable before UAC. SGFG TUN never elevates, or gives
// an uplink exception to, an editable/portable install or arbitrary sibling.
func VerifyAppImage(path string) error {
	base, err := programFiles()
	if err != nil {
		return err
	}
	var name string
	for _, n := range []string{"sgfg-ng.exe", "sgfg-driver-helper.exe"} {
		if strings.EqualFold(path, filepath.Join(base, "SGFG", "SGFG-NG", n)) {
			name = n
			break
		}
	}
	if name == "" {
		return errors.New("TUN requires sgfg-ng.exe and sgfg-driver-helper.exe under Program Files\\SGFG\\SGFG-NG")
	}
	var held lockedFiles
	defer held.close()
	if err := held.dirs(filepath.Dir(path)); err != nil {
		return err
	}
	_, err = held.open(path, false, false)
	return err
}
func openBackend() (*lockedFiles, string, error) {
	base, err := programFiles()
	if err != nil {
		return nil, "", err
	}
	dir := filepath.Join(base, "SGFG", backendDir)
	held := new(lockedFiles)
	ok := false
	defer func() {
		if !ok {
			held.close()
		}
	}()
	if err := held.dirs(dir); err != nil {
		return nil, "", err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", err
	}
	found := false
	for _, entry := range entries {
		n := entry.Name()
		var digest string
		switch strings.ToLower(n) {
		case backendName:
			digest = backendHash
			found = true
		case "libcronet.dll":
			digest = cronetHash
		case "license":
			digest = licenseHash
		default:
			return nil, "", fmt.Errorf("unsupported sidecar in dedicated backend directory: %s", n)
		}
		f, err := held.open(filepath.Join(dir, n), false, false)
		if err != nil {
			return nil, "", err
		}
		h := sha256.New()
		size, err := io.Copy(h, io.LimitReader(f, 200<<20))
		if err != nil {
			return nil, "", err
		}
		if size >= 200<<20 || fmt.Sprintf("%x", h.Sum(nil)) != digest {
			return nil, "", fmt.Errorf("%s is not the pinned upstream release file", n)
		}
	}
	if !found {
		return nil, "", errors.New("official sing-box.exe is not installed")
	}
	ok = true
	return held, filepath.Join(dir, backendName), nil
}
