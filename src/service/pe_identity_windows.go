//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	versionDLL                 = windows.NewLazySystemDLL("version.dll")
	crypt32DLL                 = windows.NewLazySystemDLL("crypt32.dll")
	procGetFileVersionInfoSize = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfo     = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValue          = versionDLL.NewProc("VerQueryValueW")
	procCryptQueryObject       = crypt32DLL.NewProc("CryptQueryObject")
	procCryptMsgGetParam       = crypt32DLL.NewProc("CryptMsgGetParam")
	procCertFindCertificate    = crypt32DLL.NewProc("CertFindCertificateInStore")
	procCertGetNameString      = crypt32DLL.NewProc("CertGetNameStringW")
	procCertFreeCertificateCtx = crypt32DLL.NewProc("CertFreeCertificateContext")
	procCertCloseStore         = crypt32DLL.NewProc("CertCloseStore")
	procCryptMsgClose          = crypt32DLL.NewProc("CryptMsgClose")
)

const (
	certQueryObjectFile            = 1
	certQueryContentFlagPkcs7Emb   = 1 << 10 // CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED
	certQueryFormatFlagBinary      = 1 << 1
	cmsgSignerInfoParam            = 6
	certFindSubjectCert            = 0x000B0000
	x509AsnEncoding                = 0x00000001
	pkcs7AsnEncoding               = 0x00010000
	certNameSimpleDisplayType      = 4
)

// PEIdentity stores offline-extracted PE version strings and embedded Authenticode signer CN.
// Extraction reads ONLY local file bytes (zero network CRL/OCSP requests).
type PEIdentity struct {
	CompanyName string
	ProductName string
	SignerCN    string
}

type cachedPEIdentity struct {
	size    int64
	modUnix int64
	id      PEIdentity
}

// PEIdentityCache caches offline PE identity lookups by file path + size + mtime
// so every executable is inspected at most once.
type PEIdentityCache struct {
	mu    sync.RWMutex
	items map[string]cachedPEIdentity
}

func NewPEIdentityCache() *PEIdentityCache {
	return &PEIdentityCache{
		items: make(map[string]cachedPEIdentity, 256),
	}
}

func (c *PEIdentityCache) Lookup(exePath string) PEIdentity {
	clean := filepath.Clean(strings.TrimSpace(exePath))
	if clean == "" {
		return PEIdentity{}
	}
	low := strings.ToLower(clean)
	// Fast skip for core Windows OS directories (never Russian third-party apps; zero disk I/O).
	if strings.HasPrefix(low, `c:\windows\system32\`) ||
		strings.HasPrefix(low, `c:\windows\syswow64\`) ||
		strings.HasPrefix(low, `c:\windows\winsxs\`) ||
		strings.HasPrefix(low, `c:\windows\servicing\`) {
		return PEIdentity{}
	}

	st, err := os.Stat(clean)
	if err != nil || st.IsDir() {
		return PEIdentity{}
	}
	sz := st.Size()
	mt := st.ModTime().Unix()

	c.mu.RLock()
	if hit, ok := c.items[low]; ok && hit.size == sz && hit.modUnix == mt {
		c.mu.RUnlock()
		return hit.id
	}
	c.mu.RUnlock()

	id := readOfflinePEIdentity(clean)

	c.mu.Lock()
	if len(c.items) > 4096 {
		c.items = make(map[string]cachedPEIdentity, 256)
	}
	c.items[low] = cachedPEIdentity{size: sz, modUnix: mt, id: id}
	c.mu.Unlock()
	return id
}

func readOfflinePEIdentity(exePath string) PEIdentity {
	var id PEIdentity
	id.CompanyName, id.ProductName = readPEVersionStrings(exePath)
	id.SignerCN = readOfflineAuthenticodeSignerCN(exePath)
	return id
}

func readPEVersionStrings(exePath string) (company string, product string) {
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return "", ""
	}
	var handle uint32
	sz, _, _ := procGetFileVersionInfoSize.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&handle)))
	if sz == 0 || sz > 2*1024*1024 {
		return "", ""
	}
	buf := make([]byte, sz)
	r1, _, _ := procGetFileVersionInfo.Call(uintptr(unsafe.Pointer(pathPtr)), 0, sz, uintptr(unsafe.Pointer(&buf[0])))
	if r1 == 0 {
		return "", ""
	}

	queryStr := func(subBlock string) string {
		sbPtr, err := windows.UTF16PtrFromString(subBlock)
		if err != nil {
			return ""
		}
		var valPtr unsafe.Pointer
		var valLen uint32
		ok, _, _ := procVerQueryValue.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(sbPtr)),
			uintptr(unsafe.Pointer(&valPtr)),
			uintptr(unsafe.Pointer(&valLen)),
		)
		if ok == 0 || valPtr == nil || valLen == 0 {
			return ""
		}
		if valLen > 512 {
			valLen = 512
		}
		u16 := unsafe.Slice((*uint16)(valPtr), valLen)
		return strings.TrimSpace(windows.UTF16ToString(u16))
	}

	// Collect language/codepage pairs from \VarFileInfo\Translation, plus standard fallbacks.
	var langCPs []string
	transPtr, _ := windows.UTF16PtrFromString(`\VarFileInfo\Translation`)
	var tPtr unsafe.Pointer
	var tLen uint32
	if ok, _, _ := procVerQueryValue.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(transPtr)),
		uintptr(unsafe.Pointer(&tPtr)),
		uintptr(unsafe.Pointer(&tLen)),
	); ok != 0 && tPtr != nil && tLen >= 4 {
		raw := unsafe.Slice((*byte)(tPtr), tLen)
		for i := 0; i+4 <= len(raw) && i < 32; i += 4 {
			lang := binary.LittleEndian.Uint16(raw[i : i+2])
			cp := binary.LittleEndian.Uint16(raw[i+2 : i+4])
			langCPs = append(langCPs, fmt.Sprintf("%04x%04x", lang, cp))
		}
	}
	langCPs = append(langCPs, "040904b0", "041904b0", "040904e4", "000004b0")

	for _, lcp := range langCPs {
		if company == "" {
			company = queryStr(`\StringFileInfo\` + lcp + `\CompanyName`)
		}
		if product == "" {
			product = queryStr(`\StringFileInfo\` + lcp + `\ProductName`)
		}
		if company != "" && product != "" {
			break
		}
	}
	return company, product
}

// cryptDataBlob / certInfoSubset match Windows wincrypt.h layout on amd64.
type cryptDataBlob struct {
	cbData uint32
	_      uint32
	pbData uintptr
}

type cryptAlgorithmIdentifier struct {
	pszObjId   uintptr
	parameters cryptDataBlob
}

type cmsgSignerInfoHeader struct {
	dwVersion    uint32
	_            uint32
	issuer       cryptDataBlob
	serialNumber cryptDataBlob
}

type certInfoLookup struct {
	dwVersion            uint32
	_                    uint32
	serialNumber         cryptDataBlob
	signatureAlgorithm   cryptAlgorithmIdentifier
	issuer               cryptDataBlob
	notBefore            uint64
	notAfter             uint64
	subject              cryptDataBlob
	subjectPublicKeyInfo [56]byte
	issuerUniqueId       [24]byte
	subjectUniqueId      [24]byte
	cExtension           uint32
	_                    uint32
	rgExtension          uintptr
}

// readOfflineAuthenticodeSignerCN extracts the signer's simple display name directly from the
// embedded PKCS#7 signature inside a PE file without making any network/OCSP/CRL calls.
func readOfflineAuthenticodeSignerCN(exePath string) string {
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return ""
	}
	var encoding, contentType, formatType uint32
	var hStore, hMsg uintptr
	r1, _, _ := procCryptQueryObject.Call(
		certQueryObjectFile,
		uintptr(unsafe.Pointer(pathPtr)),
		certQueryContentFlagPkcs7Emb,
		certQueryFormatFlagBinary,
		0,
		uintptr(unsafe.Pointer(&encoding)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&hStore)),
		uintptr(unsafe.Pointer(&hMsg)),
		0,
	)
	if r1 == 0 || hStore == 0 || hMsg == 0 {
		if hStore != 0 {
			_, _, _ = procCertCloseStore.Call(hStore, 0)
		}
		if hMsg != 0 {
			_, _, _ = procCryptMsgClose.Call(hMsg)
		}
		return ""
	}
	defer procCertCloseStore.Call(hStore, 0)
	defer procCryptMsgClose.Call(hMsg)

	var signerInfoSize uint32
	ok, _, _ := procCryptMsgGetParam.Call(hMsg, cmsgSignerInfoParam, 0, 0, uintptr(unsafe.Pointer(&signerInfoSize)))
	if ok == 0 || signerInfoSize < uint32(unsafe.Sizeof(cmsgSignerInfoHeader{})) || signerInfoSize > 256*1024 {
		return ""
	}
	buf := make([]byte, signerInfoSize)
	ok, _, _ = procCryptMsgGetParam.Call(hMsg, cmsgSignerInfoParam, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&signerInfoSize)))
	if ok == 0 {
		return ""
	}
	hdr := (*cmsgSignerInfoHeader)(unsafe.Pointer(&buf[0]))

	var ci certInfoLookup
	ci.issuer = hdr.issuer
	ci.serialNumber = hdr.serialNumber

	certCtx, _, _ := procCertFindCertificate.Call(
		hStore,
		x509AsnEncoding|pkcs7AsnEncoding,
		0,
		certFindSubjectCert,
		uintptr(unsafe.Pointer(&ci)),
		0,
	)
	if certCtx == 0 {
		return ""
	}
	defer procCertFreeCertificateCtx.Call(certCtx)

	nameBuf := make([]uint16, 256)
	n, _, _ := procCertGetNameString.Call(
		certCtx,
		certNameSimpleDisplayType,
		0,
		0,
		uintptr(unsafe.Pointer(&nameBuf[0])),
		uintptr(len(nameBuf)),
	)
	if n <= 1 {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(nameBuf[:n]))
}
