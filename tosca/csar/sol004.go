package csar

import (
	"bufio"
	"bytes"
	contextpkg "context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash"
	"io"
	pathpkg "path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zip"
	"github.com/tliron/exturl"
)

// VNF package checks according to ETSI GS NFV-SOL 004 V3.3.1 (2020-08):
//   https://www.etsi.org/deliver/etsi_gs/NFV-SOL/001_099/004/03.03.01_60/gs_NFV-SOL004v030301p.pdf
//
// They apply only to a CSAR with a TOSCA-Metadata directory that declares itself to be a VNF
// package by using one of the TOSCA.meta keynames of SOL004 clause 4.1.2.3, because these
// keynames are not defined by TOSCA. The signatures are checked for structure and presence only:
// verifying them requires the trusted root certificate of the NFVO (SOL004 clause 5.1).

const (
	SOL004_ENTRY_MANIFEST    = "ETSI-Entry-Manifest"
	SOL004_ENTRY_CHANGE_LOG  = "ETSI-Entry-Change-Log"
	SOL004_ENTRY_TESTS       = "ETSI-Entry-Tests"
	SOL004_ENTRY_LICENSES    = "ETSI-Entry-Licenses"
	SOL004_ENTRY_CERTIFICATE = "ETSI-Entry-Certificate"
)

var sol004Entries = []string{SOL004_ENTRY_MANIFEST, SOL004_ENTRY_CHANGE_LOG, SOL004_ENTRY_TESTS, SOL004_ENTRY_LICENSES, SOL004_ENTRY_CERTIFICATE}

// SOL004 table 4.3.2-1
var sol004ManifestMetadataNames = []string{
	"vnfd_id",
	"vnf_provider_id",
	"vnf_product_name",
	"vnf_release_date_time",
	"vnf_software_version",
	"vnf_package_version",
	"compatible_specification_versions",
	"vnfm_info",
}

// compatible_specification_versions is not required (note 4)
var sol004RequiredManifestMetadataNames = []string{
	"vnfd_id",
	"vnf_provider_id",
	"vnf_product_name",
	"vnf_release_date_time",
	"vnf_software_version",
	"vnf_package_version",
	"vnfm_info",
}

// SOL004 table 4.3.2-1 notes 1 and 2 against the VNF node properties of ETSI GS NFV-SOL 001
var sol004ManifestVNFProperties = []struct {
	Name     string
	Property string
}{
	{"vnfd_id", "descriptor_id"},
	{"vnf_provider_id", "provider"},
	{"vnf_product_name", "product_name"},
	{"vnf_software_version", "software_version"},
	{"vnf_package_version", "descriptor_version"},
	{"vnfm_info", "vnfm_info"},
}

var sol004VersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var sol004NonManoArtifactSetRe = regexp.MustCompile(`^[0-9a-z_-]+(\.[0-9a-z_-]+)*$`)

const oidSignedData = "1.2.840.113549.1.7.2"

// Whether the TOSCA.meta declares a VNF package (SOL004 clause 4.1.2.3, including the deprecated keynames)
func IsSOL004(meta *Meta) bool {
	if (meta == nil) || (meta.Keys == nil) {
		return false
	}
	for _, name := range sol004Entries {
		if _, ok := meta.Keys[name]; ok {
			return true
		}
		if _, ok := meta.Keys[strings.TrimPrefix(name, "ETSI-")]; ok {
			return true
		}
	}
	return false
}

//
// VNF
//

// The VNF node template values of the VNFD that the manifest is compared with. Values that could
// not be determined (e.g. function calls) are absent.
type VNF struct {
	Name       string
	Properties map[string]string
	VnfmInfo   []string
}

//
// SOL004Problem
//

type SOL004Problem struct {
	// Path in the archive, or empty for the archive itself
	Path    string
	Row     int
	Message string
}

//
// SOL004Check
//

type SOL004Check struct {
	Meta *Meta
	// Paths in the archive of the artifacts declared in the VNFD
	Artifacts []string
	// URLs of the artifacts declared in the VNFD that are not in the archive
	ExternalArtifacts []string
	VNFs              []VNF

	problems []SOL004Problem
	files    map[string]*zip.File
	paths    []string
}

func (self *SOL004Check) report(path string, row int, format string, arg ...any) {
	self.problems = append(self.problems, SOL004Problem{path, row, fmt.Sprintf(format, arg...)})
}

// Returns all problems found in the CSAR at csarUrl
func (self *SOL004Check) Check(context contextpkg.Context, csarUrl exturl.URL, format string) []SOL004Problem {
	if format == "" {
		format = csarUrl.Format()
	}

	switch format {
	case "zip", "csar":
	default:
		self.report("", -1, "VNF package is not a zip archive (ETSI GS NFV-SOL 004 clause 4.2)")
		return self.problems
	}

	zipReader, err := exturl.NewZipURL("", csarUrl).OpenArchive(context)
	if err != nil {
		self.report("", -1, "could not open VNF package: %s", err.Error())
		return self.problems
	}
	defer zipReader.Close()

	self.files = make(map[string]*zip.File)
	for _, file := range zipReader.ZipReader.File {
		if !strings.HasSuffix(file.Name, "/") {
			self.files[file.Name] = file
			self.paths = append(self.paths, file.Name)
		}
	}
	sort.Strings(self.paths)

	manifestPath := self.checkMeta()
	certificate := self.checkCertificateFile()

	if manifestPath != "" {
		if manifest := self.readManifest(manifestPath); manifest != nil {
			self.checkManifest(manifest, certificate)
		}
	}

	self.checkArtifactSignatures(manifestPath, certificate)

	return self.problems
}

// SOL004 clause 4.1.2.3 and clauses 4.3.2 to 4.3.6
func (self *SOL004Check) checkMeta() string {
	get := func(name string) (string, bool) {
		value, ok := self.Meta.Keys[name]
		deprecatedName := strings.TrimPrefix(name, "ETSI-")
		deprecatedValue, deprecatedOk := self.Meta.Keys[deprecatedName]
		if ok && deprecatedOk && (value != deprecatedValue) {
			self.report(TOSCA_META_PATH, -1, "%q and %q do not point to the same value: %q and %q (ETSI GS NFV-SOL 004 clause 4.1.2.3)", name, deprecatedName, value, deprecatedValue)
		}
		if ok {
			return value, true
		}
		return deprecatedValue, deprecatedOk
	}

	for _, name := range []string{SOL004_ENTRY_MANIFEST, SOL004_ENTRY_CHANGE_LOG, SOL004_ENTRY_LICENSES} {
		if _, ok := get(name); !ok {
			self.report(TOSCA_META_PATH, -1, "TOSCA.meta does not contain required %q (ETSI GS NFV-SOL 004 clause 4.1.2.3)", name)
		}
	}

	var manifestPath string
	if value, ok := get(SOL004_ENTRY_MANIFEST); ok {
		if path := self.findFile(SOL004_ENTRY_MANIFEST, value, "4.3.2"); path != "" {
			manifestPath = path
		}
	}

	if value, ok := get(SOL004_ENTRY_CHANGE_LOG); ok {
		self.findFile(SOL004_ENTRY_CHANGE_LOG, value, "4.3.3")
	}

	if value, ok := get(SOL004_ENTRY_TESTS); ok {
		self.findDirectory(SOL004_ENTRY_TESTS, value, "4.3.4")
	}

	if value, ok := get(SOL004_ENTRY_LICENSES); ok {
		// The license information shall include a single license term for the whole VNF
		if files := self.findDirectory(SOL004_ENTRY_LICENSES, value, "4.3.5"); files == 0 {
			self.report(TOSCA_META_PATH, -1, "%q directory %q does not contain license information (ETSI GS NFV-SOL 004 clause 4.3.5)", SOL004_ENTRY_LICENSES, value)
		}
	}

	if value, ok := get(SOL004_ENTRY_CERTIFICATE); ok {
		self.findFile(SOL004_ENTRY_CERTIFICATE, value, "4.3.6")
	}

	return manifestPath
}

func (self *SOL004Check) findFile(name string, value string, clause string) string {
	path := cleanPath(value)
	if _, ok := self.files[path]; ok {
		return path
	}
	if self.countDirectory(path) > 0 {
		self.report(TOSCA_META_PATH, -1, "%q is a directory instead of a file: %q (ETSI GS NFV-SOL 004 clause %s)", name, value, clause)
	} else {
		self.report(TOSCA_META_PATH, -1, "%q file not found in archive: %q (ETSI GS NFV-SOL 004 clause %s)", name, value, clause)
	}
	return ""
}

// Returns the number of files in the directory, -1 if not found
func (self *SOL004Check) findDirectory(name string, value string, clause string) int {
	path := cleanPath(value)
	if _, ok := self.files[path]; ok {
		self.report(TOSCA_META_PATH, -1, "%q is a file instead of a directory: %q (ETSI GS NFV-SOL 004 clause %s)", name, value, clause)
		return -1
	}
	count := self.countDirectory(path)
	if count == 0 {
		self.report(TOSCA_META_PATH, -1, "%q directory not found in archive: %q (ETSI GS NFV-SOL 004 clause %s)", name, value, clause)
		return -1
	}
	return count
}

func (self *SOL004Check) countDirectory(path string) int {
	prefix := strings.TrimSuffix(path, "/") + "/"
	count := 0
	for _, path_ := range self.paths {
		if strings.HasPrefix(path_, prefix) {
			count++
		}
	}
	return count
}

// Returns the certificate file path if declared and valid
func (self *SOL004Check) checkCertificateFile() string {
	value, ok := self.Meta.Keys[SOL004_ENTRY_CERTIFICATE]
	if !ok {
		if value, ok = self.Meta.Keys[strings.TrimPrefix(SOL004_ENTRY_CERTIFICATE, "ETSI-")]; !ok {
			return ""
		}
	}
	path := cleanPath(value)
	if _, ok := self.files[path]; !ok {
		// Reported by checkMeta
		return ""
	}
	if data, err := self.readFile(path); err == nil {
		if !hasCertificate(data) {
			self.report(path, -1, "certificate file does not contain an X.509 certificate (ETSI GS NFV-SOL 004 clauses 4.3.6 and 5.2)")
			return ""
		}
	} else {
		self.report(path, -1, "could not read certificate file: %s", err.Error())
		return ""
	}
	return path
}

//
// Manifest
//

type manifestEntry struct {
	Name  string
	Value string
	Row   int
}

type manifestBlock struct {
	Source    manifestEntry
	Algorithm *manifestEntry
	Hash      *manifestEntry
	Signature *manifestEntry
	Cert      *manifestEntry
}

type manifestNonManoSet struct {
	Name    manifestEntry
	Sources []manifestEntry
}

type manifest struct {
	Path          string
	Metadata      map[string]manifestEntry
	Blocks        []*manifestBlock
	NonManoSets   []*manifestNonManoSet
	Signature     []byte
	SignatureType string
	SignatureRow  int
}

func (self *SOL004Check) readManifest(path string) *manifest {
	data, err := self.readFile(path)
	if err != nil {
		self.report(path, -1, "could not read manifest file: %s", err.Error())
		return nil
	}

	manifest := manifest{Path: path, Metadata: make(map[string]manifestEntry)}

	const (
		stateStart = iota
		stateMetadata
		stateBlocks
		stateNonMano
		stateSignature
		stateAfterSignature
	)

	state := stateStart
	var signature strings.Builder
	var signatureEnd string
	var block *manifestBlock
	var nonManoSet *manifestNonManoSet
	reportedLateEntry := false
	reportedAfterSignature := false

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	row := 0
	for scanner.Scan() {
		row++
		line := strings.TrimRight(scanner.Text(), " \t\r")
		trimmed := strings.TrimSpace(line)

		switch state {
		case stateSignature:
			if trimmed == signatureEnd {
				state = stateAfterSignature
			} else {
				signature.WriteString(trimmed)
				signature.WriteString("\n")
			}
			continue
		case stateAfterSignature:
			if (trimmed != "") && !reportedAfterSignature {
				self.report(path, row, "content after the manifest signature; the signature shall be included at the end of the file (ETSI GS NFV-SOL 004 clause 5.3)")
				reportedAfterSignature = true
			}
			continue
		}

		if trimmed == "" {
			if state == stateMetadata {
				state = stateBlocks
			}
			continue
		}

		if strings.HasPrefix(trimmed, "-----BEGIN ") && strings.HasSuffix(trimmed, "-----") {
			manifest.SignatureType = strings.TrimSuffix(strings.TrimPrefix(trimmed, "-----BEGIN "), "-----")
			manifest.SignatureRow = row
			signatureEnd = "-----END " + manifest.SignatureType + "-----"
			signature.WriteString(trimmed)
			signature.WriteString("\n")
			state = stateSignature
			continue
		}

		name, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			self.report(path, row, "malformed line in manifest, not a name-value pair: %s (ETSI GS NFV-SOL 004 clause 4.3.2)", trimmed)
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		entry := manifestEntry{name, value, row}

		if state == stateStart {
			state = stateMetadata
			if (name == "metadata") && (value == "") {
				continue
			}
		}

		if (name == "non_mano_artifact_sets") && (value == "") {
			if state == stateNonMano {
				self.report(path, row, "\"non_mano_artifact_sets\" declared more than once in manifest (ETSI GS NFV-SOL 004 clause 4.3.7)")
			}
			state = stateNonMano
			continue
		}

		if (state == stateMetadata) && (name == "Source") {
			state = stateBlocks
		}

		switch state {
		case stateMetadata:
			if _, ok := manifest.Metadata[name]; ok {
				self.report(path, row, "manifest metadata name %q is included more than once (ETSI GS NFV-SOL 004 clause 4.3.2)", name)
			} else if !contains(sol004ManifestMetadataNames, name) {
				self.report(path, row, "manifest metadata name %q is not one of those specified in table 4.3.2-1 (ETSI GS NFV-SOL 004 clause 4.3.2)", name)
			} else {
				manifest.Metadata[name] = entry
			}

		case stateBlocks:
			switch name {
			case "Source":
				block = &manifestBlock{Source: entry}
				manifest.Blocks = append(manifest.Blocks, block)
			case "Algorithm", "Hash", "Signature", "Certificate":
				if block == nil {
					self.report(path, row, "manifest %q is not in a block that starts with \"Source\" (ETSI GS NFV-SOL 004 clause 5.3)", name)
					continue
				}
				field := map[string]**manifestEntry{"Algorithm": &block.Algorithm, "Hash": &block.Hash, "Signature": &block.Signature, "Certificate": &block.Cert}[name]
				if *field != nil {
					self.report(path, row, "manifest %q is included more than once in the block of %q (ETSI GS NFV-SOL 004 clause 5.3)", name, block.Source.Value)
				} else {
					*field = &entry
				}
			}

		case stateNonMano:
			switch name {
			case "Source":
				if nonManoSet == nil {
					self.report(path, row, "manifest non-MANO artifact \"Source\" is not under a non-MANO artifact set identifier (ETSI GS NFV-SOL 004 clause 4.3.7)")
				} else {
					nonManoSet.Sources = append(nonManoSet.Sources, entry)
				}
			case "Algorithm", "Hash", "Signature", "Certificate":
				if !reportedLateEntry {
					self.report(path, row, "manifest %q after \"non_mano_artifact_sets\"; non-MANO artifact sets shall be declared at the end of the manifest file (ETSI GS NFV-SOL 004 clause 4.3.7)", name)
					reportedLateEntry = true
				}
			default:
				if value != "" {
					self.report(path, row, "malformed non-MANO artifact set entry in manifest: %s (ETSI GS NFV-SOL 004 clause 4.3.7)", trimmed)
				} else {
					nonManoSet = &manifestNonManoSet{Name: entry}
					manifest.NonManoSets = append(manifest.NonManoSets, nonManoSet)
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		self.report(path, -1, "could not read manifest file: %s", err.Error())
		return nil
	}

	if state == stateSignature {
		self.report(path, manifest.SignatureRow, "manifest signature does not end with %q (IETF RFC 7468)", signatureEnd)
		manifest.SignatureType = ""
	} else if manifest.SignatureType != "" {
		manifest.Signature = []byte(signature.String() + signatureEnd + "\n")
	}

	return &manifest
}

func (self *SOL004Check) checkManifest(manifest *manifest, certificate string) {
	path := manifest.Path

	// Metadata (SOL004 clause 4.3.2)
	for _, name := range sol004RequiredManifestMetadataNames {
		if _, ok := manifest.Metadata[name]; !ok {
			self.report(path, -1, "manifest metadata does not contain required %q (ETSI GS NFV-SOL 004 clause 4.3.2)", name)
		}
	}
	if entry, ok := manifest.Metadata["vnf_release_date_time"]; ok {
		if _, err := time.Parse(time.RFC3339, entry.Value); err != nil {
			self.report(path, entry.Row, "manifest \"vnf_release_date_time\" is not formatted according to IETF RFC 3339: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", entry.Value)
		}
	}
	if entry, ok := manifest.Metadata["compatible_specification_versions"]; ok {
		for _, version := range splitList(entry.Value) {
			if !sol004VersionRe.MatchString(version) {
				self.report(path, entry.Row, "manifest \"compatible_specification_versions\" entry is not formatted as <x>.<y>.<z>: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", version)
			}
		}
	}
	for _, name := range sol004RequiredManifestMetadataNames {
		if entry, ok := manifest.Metadata[name]; ok && (entry.Value == "") {
			self.report(path, entry.Row, "manifest %q is empty (ETSI GS NFV-SOL 004 clause 4.3.2)", name)
		}
	}
	self.checkManifestVNFD(manifest)

	// Files (SOL004 clauses 4.3.2 and 5.3)
	sources := make(map[string]*manifestBlock)
	digests := false
	external := false
	for _, block := range manifest.Blocks {
		if (block.Hash != nil) || (block.Algorithm != nil) {
			digests = true
		}
		if isURI(block.Source.Value) {
			external = true
			sources[block.Source.Value] = block
		} else {
			source := cleanPath(block.Source.Value)
			if _, ok := sources[source]; ok {
				self.report(path, block.Source.Row, "manifest lists %q more than once (ETSI GS NFV-SOL 004 clause 4.3.2)", block.Source.Value)
			}
			sources[source] = block
			if _, ok := self.files[source]; !ok {
				self.report(path, block.Source.Row, "manifest \"Source\" not found in archive: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", block.Source.Value)
			}
		}
	}

	for _, path_ := range self.paths {
		if path_ == path {
			// The manifest file itself may be included in the list
			continue
		}
		if _, ok := sources[path_]; !ok {
			self.report(path, -1, "manifest does not list file contained in the package: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", path_)
		}
	}
	for _, url := range self.ExternalArtifacts {
		if _, ok := sources[url]; !ok {
			self.report(path, -1, "manifest does not list file referenced from the package: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", url)
		}
	}

	if digests {
		// Option 1 (SOL004 clause 5.1): each block shall contain a digest
		for _, block := range manifest.Blocks {
			self.checkDigest(path, block)
		}
	} else if external {
		self.report(path, -1, "manifest does not contain digests although the package refers to external files (ETSI GS NFV-SOL 004 clauses 4.3.2 and 5.1)")
	}

	// Signatures and certificates of external artifacts (SOL004 clause 5.4)
	for _, block := range manifest.Blocks {
		if isURI(block.Source.Value) {
			if block.Signature == nil {
				self.report(path, block.Source.Row, "manifest block of external artifact %q does not contain \"Signature\" (ETSI GS NFV-SOL 004 clause 5.4)", block.Source.Value)
			} else if _, ok := self.files[cleanPath(block.Signature.Value)]; !ok {
				self.report(path, block.Signature.Row, "manifest \"Signature\" not found in archive: %q (ETSI GS NFV-SOL 004 clause 5.4)", block.Signature.Value)
			} else if (block.Cert == nil) && (certificate == "") && !self.signatureFileHasCertificate(cleanPath(block.Signature.Value)) {
				self.report(path, block.Source.Row, "no X.509 certificate for external artifact %q (ETSI GS NFV-SOL 004 clause 5.4)", block.Source.Value)
			}
			if block.Cert != nil {
				if _, ok := self.files[cleanPath(block.Cert.Value)]; !ok {
					self.report(path, block.Cert.Row, "manifest \"Certificate\" not found in archive: %q (ETSI GS NFV-SOL 004 clause 5.4)", block.Cert.Value)
				}
			}
		} else {
			for _, entry := range []*manifestEntry{block.Signature, block.Cert} {
				if entry != nil {
					if _, ok := self.files[cleanPath(entry.Value)]; !ok {
						self.report(path, entry.Row, "manifest %q not found in archive: %q (ETSI GS NFV-SOL 004 clause 5.4)", entry.Name, entry.Value)
					}
				}
			}
		}
	}

	// Non-MANO artifact sets (SOL004 clause 4.3.7)
	for _, set := range manifest.NonManoSets {
		if !sol004NonManoArtifactSetRe.MatchString(set.Name.Name) {
			self.report(path, set.Name.Row, "malformed non-MANO artifact set identifier: %q (ETSI GS NFV-SOL 004 clause 4.3.7)", set.Name.Name)
		}
		prefix := ""
		for index, source := range set.Sources {
			source_ := cleanPath(source.Value)
			if !strings.Contains(source_, "/") {
				self.report(path, source.Row, "non-MANO artifact is in the root of the archive: %q (ETSI GS NFV-SOL 004 clause 4.3.7)", source.Value)
				continue
			}
			if _, ok := self.files[source_]; !ok {
				self.report(path, source.Row, "non-MANO artifact not found in archive: %q (ETSI GS NFV-SOL 004 clause 4.3.7)", source.Value)
			} else if _, ok := sources[source_]; !ok && digests {
				self.report(path, source.Row, "non-MANO artifact is not in the list of manifest blocks: %q (ETSI GS NFV-SOL 004 clause 4.3.7)", source.Value)
			}
			top := strings.SplitN(source_, "/", 2)[0]
			if index == 0 {
				prefix = top
			} else if (prefix != "") && (top != prefix) {
				self.report(path, set.Name.Row, "files of non-MANO artifact set %q do not share a common path prefix other than the root of the package (ETSI GS NFV-SOL 004 clause 4.3.7)", set.Name.Name)
				prefix = ""
			}
		}
	}

	// Signature (SOL004 clauses 5.1 to 5.3)
	cmsCertificate := false
	if manifest.SignatureType == "" {
		self.report(path, -1, "manifest is not signed: no CMS or PKCS#7 signature at the end of the file (ETSI GS NFV-SOL 004 clauses 5.1 and 5.3)")
	} else if (manifest.SignatureType != "CMS") && (manifest.SignatureType != "PKCS7") {
		self.report(path, manifest.SignatureRow, "manifest signature format is not CMS or PKCS#7: %q (ETSI GS NFV-SOL 004 clause 5.3)", manifest.SignatureType)
	} else if block, _ := pem.Decode(manifest.Signature); block == nil {
		self.report(path, manifest.SignatureRow, "manifest signature is not encoded according to IETF RFC 7468 (ETSI GS NFV-SOL 004 clause 5.3)")
	} else if hasCertificate_, err := parseSignedData(block.Bytes); err != nil {
		self.report(path, manifest.SignatureRow, "manifest signature is not a CMS SignedData structure: %s (ETSI GS NFV-SOL 004 clause 5.3)", err.Error())
	} else {
		cmsCertificate = hasCertificate_
	}

	if digests && (certificate == "") && !cmsCertificate {
		// Option 1 (SOL004 clauses 5.1 and 5.2)
		self.report(path, -1, "package does not include an X.509 certificate, neither in a certificate file nor in the manifest signature (ETSI GS NFV-SOL 004 clauses 4.3.6 and 5.2)")
	}

	// Change history (SOL004 clause 4.3.3): "All the changes in the VNF package shall be versioned,
	// tracked and inventoried in the change history file", so the change history file must have an
	// entry for this version of the package
	if entry, ok := manifest.Metadata["vnf_package_version"]; ok && (entry.Value != "") {
		if changeLog := self.changeLogPath(); changeLog != "" {
			if data, err := self.readFile(changeLog); err == nil {
				if !bytes.Contains(data, []byte(entry.Value)) {
					self.report(changeLog, -1, "change history file does not have an entry for vnf_package_version %q (ETSI GS NFV-SOL 004 clause 4.3.3)", entry.Value)
				}
			} else {
				self.report(changeLog, -1, "could not read change history file: %s", err.Error())
			}
		}
	}
}

// SOL004 table 4.3.2-1 notes 1 and 2
func (self *SOL004Check) checkManifestVNFD(manifest *manifest) {
	for _, vnf := range self.VNFs {
		for _, pair := range sol004ManifestVNFProperties {
			entry, ok := manifest.Metadata[pair.Name]
			if !ok {
				continue
			}
			if pair.Property == "vnfm_info" {
				if vnf.VnfmInfo == nil {
					continue
				}
				if !sameStrings(splitList(entry.Value), vnf.VnfmInfo) {
					self.report(manifest.Path, entry.Row, "manifest %q is not identical to the VNFD: %q vs. %q in node template %q (ETSI GS NFV-SOL 004 clause 4.3.2)", pair.Name, entry.Value, strings.Join(vnf.VnfmInfo, ","), vnf.Name)
				}
			} else if value, ok := vnf.Properties[pair.Property]; ok && (value != entry.Value) {
				self.report(manifest.Path, entry.Row, "manifest %q is not identical to the VNFD %q: %q vs. %q in node template %q (ETSI GS NFV-SOL 004 clause 4.3.2)", pair.Name, pair.Property, entry.Value, value, vnf.Name)
			}
		}
	}
}

func (self *SOL004Check) checkDigest(path string, block *manifestBlock) {
	if block.Algorithm == nil {
		self.report(path, block.Source.Row, "manifest block of %q does not contain \"Algorithm\" (ETSI GS NFV-SOL 004 clause 5.3)", block.Source.Value)
	}
	if block.Hash == nil {
		self.report(path, block.Source.Row, "manifest block of %q does not contain \"Hash\" (ETSI GS NFV-SOL 004 clause 5.3)", block.Source.Value)
		return
	}
	if block.Algorithm == nil {
		return
	}

	var hash_ hash.Hash
	switch strings.ToLower(block.Algorithm.Value) {
	case "sha-256":
		hash_ = sha256.New()
	case "sha-512":
		hash_ = sha512.New()
	default:
		self.report(path, block.Algorithm.Row, "manifest \"Algorithm\" is not \"sha-256\" or \"sha-512\": %q (ETSI GS NFV-SOL 004 clause 5.3)", block.Algorithm.Value)
		return
	}

	expected, err := hex.DecodeString(block.Hash.Value)
	if (err != nil) || (len(expected) != hash_.Size()) {
		self.report(path, block.Hash.Row, "manifest \"Hash\" is not a hexadecimal %s digest: %q (ETSI GS NFV-SOL 004 clause 5.3)", block.Algorithm.Value, block.Hash.Value)
		return
	}

	if isURI(block.Source.Value) {
		// The consumer cannot verify the digests of external files without fetching them
		return
	}

	file, ok := self.files[cleanPath(block.Source.Value)]
	if !ok {
		return
	}
	reader, err := file.Open()
	if err != nil {
		self.report(path, block.Source.Row, "could not read %q: %s", block.Source.Value, err.Error())
		return
	}
	defer reader.Close()
	if _, err := io.Copy(hash_, reader); err != nil {
		self.report(path, block.Source.Row, "could not read %q: %s", block.Source.Value, err.Error())
		return
	}
	if !bytes.Equal(hash_.Sum(nil), expected) {
		self.report(path, block.Hash.Row, "manifest \"Hash\" of %q does not match its content (ETSI GS NFV-SOL 004 clauses 4.3.2 and 5.2)", block.Source.Value)
	}
}

// SOL004 clause 5.4
func (self *SOL004Check) checkArtifactSignatures(manifestPath string, certificate string) {
	usedSchemes := make(map[string]string)

	artifacts := make([]string, 0, len(self.Artifacts))
	seen := make(map[string]bool)
	for _, artifact := range self.Artifacts {
		artifact = cleanPath(artifact)
		if !seen[artifact] && (artifact != manifestPath) {
			seen[artifact] = true
			artifacts = append(artifacts, artifact)
		}
	}
	sort.Strings(artifacts)

	for _, artifact := range artifacts {
		if _, ok := self.files[artifact]; !ok {
			// Reported by the TOSCA parser
			continue
		}

		dir, base := pathpkg.Split(artifact)
		stem := strings.TrimSuffix(base, pathpkg.Ext(base))

		var signature string
		for _, path := range self.paths {
			if d, b := pathpkg.Split(path); d == dir {
				if strings.HasPrefix(b, base+".sig.") && (len(b) > len(base+".sig.")) {
					signature = path
					if stem != base {
						usedSchemes["keep"] = path
					}
					break
				} else if (stem != base) && strings.HasPrefix(b, stem+".sig.") && (len(b) > len(stem+".sig.")) {
					signature = path
					usedSchemes["omit"] = path
					break
				}
			}
		}

		if signature == "" {
			self.report(artifact, -1, "artifact is not signed: no sibling signature file such as %q (ETSI GS NFV-SOL 004 clause 5.4)", base+".sig.cms")
			continue
		}

		if _, ok := self.files[dir+base+".cert"]; ok {
			continue
		}
		if _, ok := self.files[dir+stem+".cert"]; ok {
			continue
		}
		if self.signatureFileHasCertificate(signature) {
			continue
		}
		if certificate != "" {
			continue
		}
		self.report(artifact, -1, "no X.509 certificate for artifact: neither a sibling certificate file, nor in signature file %q, nor %q (ETSI GS NFV-SOL 004 clause 5.4)", signature, SOL004_ENTRY_CERTIFICATE)
	}

	if (usedSchemes["keep"] != "") && (usedSchemes["omit"] != "") {
		self.report("", -1, "more than one signature file naming scheme is used: %q and %q (ETSI GS NFV-SOL 004 clause 5.4)", usedSchemes["keep"], usedSchemes["omit"])
	}
}

func (self *SOL004Check) signatureFileHasCertificate(path string) bool {
	data, err := self.readFile(path)
	if err != nil {
		return false
	}
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	hasCertificate, err := parseSignedData(data)
	return (err == nil) && hasCertificate
}

func (self *SOL004Check) changeLogPath() string {
	value, ok := self.Meta.Keys[SOL004_ENTRY_CHANGE_LOG]
	if !ok {
		if value, ok = self.Meta.Keys[strings.TrimPrefix(SOL004_ENTRY_CHANGE_LOG, "ETSI-")]; !ok {
			return ""
		}
	}
	path := cleanPath(value)
	if _, ok := self.files[path]; ok {
		return path
	}
	return ""
}

func (self *SOL004Check) readFile(path string) ([]byte, error) {
	if file, ok := self.files[path]; ok {
		reader, err := file.Open()
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		return io.ReadAll(reader)
	}
	return nil, fmt.Errorf("path %q not found in archive", path)
}

// Utils

func cleanPath(path string) string {
	path = strings.TrimPrefix(pathpkg.Clean("/"+strings.TrimSpace(path)), "/")
	return path
}

func isURI(value string) bool {
	return strings.Contains(value, "://")
}

func splitList(value string) []string {
	var list []string
	for _, entry := range strings.Split(value, ",") {
		list = append(list, strings.TrimSpace(entry))
	}
	return list
}

func sameStrings(a []string, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a_ := append([]string(nil), a...)
	b_ := append([]string(nil), b...)
	sort.Strings(a_)
	sort.Strings(b_)
	for index := range a_ {
		if a_[index] != b_[index] {
			return false
		}
	}
	return true
}

func contains(list []string, value string) bool {
	for _, value_ := range list {
		if value_ == value {
			return true
		}
	}
	return false
}

// Whether the data contains an X.509 certificate, in PEM or DER
func hasCertificate(data []byte) bool {
	rest := data
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			if _, err := x509.ParseCertificate(block.Bytes); err == nil {
				return true
			}
		}
	}
	_, err := x509.ParseCertificate(data)
	return err == nil
}

// Parses a CMS ContentInfo (IETF RFC 5652) that must contain SignedData, returning whether it
// includes at least one X.509 certificate
func parseSignedData(data []byte) (bool, error) {
	var contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(data, &contentInfo); err != nil {
		return false, fmt.Errorf("not a DER-encoded ContentInfo")
	} else if len(rest) > 0 {
		return false, fmt.Errorf("trailing data after ContentInfo")
	}
	if contentInfo.ContentType.String() != oidSignedData {
		return false, fmt.Errorf("content type is %s instead of signedData (%s)", contentInfo.ContentType.String(), oidSignedData)
	}

	var signedData asn1.RawValue
	if _, err := asn1.Unmarshal(contentInfo.Content.Bytes, &signedData); err != nil {
		return false, fmt.Errorf("malformed SignedData")
	}
	if (signedData.Class != asn1.ClassUniversal) || (signedData.Tag != asn1.TagSequence) {
		return false, fmt.Errorf("SignedData is not a SEQUENCE")
	}

	// SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL, signerInfos }
	var fields []asn1.RawValue
	rest := signedData.Bytes
	for len(rest) > 0 {
		var field asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			return false, err
		}
		fields = append(fields, field)
	}
	if len(fields) < 4 {
		return false, fmt.Errorf("SignedData is incomplete")
	}
	last := fields[len(fields)-1]
	if (last.Class != asn1.ClassUniversal) || (last.Tag != asn1.TagSet) {
		return false, fmt.Errorf("SignedData does not end with signerInfos")
	}

	for _, field := range fields[3 : len(fields)-1] {
		if (field.Class == asn1.ClassContextSpecific) && (field.Tag == 0) {
			rest := field.Bytes
			for len(rest) > 0 {
				var certificate asn1.RawValue
				var err error
				if rest, err = asn1.Unmarshal(rest, &certificate); err != nil {
					return false, err
				}
				if _, err := x509.ParseCertificate(certificate.FullBytes); err == nil {
					return true, nil
				}
			}
		}
	}

	return false, nil
}
