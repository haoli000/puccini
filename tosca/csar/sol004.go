package csar

import (
	"bufio"
	"bytes"
	contextpkg "context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"hash"
	"io"
	"net/http"
	pathpkg "path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zip"
	"github.com/tliron/exturl"
)

// VNF package checks according to ETSI GS NFV-SOL 004 V3.3.1 (2020-08):
//   https://www.etsi.org/deliver/etsi_gs/NFV-SOL/001_099/004/03.03.01_60/gs_NFV-SOL004v030301p.pdf
//
// They apply to a CSAR that declares itself to be a VNF package by using one of the TOSCA.meta
// keynames of SOL004 clause 4.1.2.3 (because these keynames are not defined by TOSCA), to the CSAR
// of a VNF package zip file in option 2 of SOL004 clause 5.1, and to any CSAR if requested
// explicitly (e.g. a CSAR without TOSCA-Metadata directory, SOL004 clause 4.1.3). The signatures
// are checked for structure and presence only: verifying them requires the trusted root
// certificate of the NFVO (SOL004 clause 5.1).

const (
	SOL004_ENTRY_MANIFEST    = "ETSI-Entry-Manifest"
	SOL004_ENTRY_CHANGE_LOG  = "ETSI-Entry-Change-Log"
	SOL004_ENTRY_TESTS       = "ETSI-Entry-Tests"
	SOL004_ENTRY_LICENSES    = "ETSI-Entry-Licenses"
	SOL004_ENTRY_CERTIFICATE = "ETSI-Entry-Certificate"

	// SOL004 clauses 4.3.3 to 4.3.5 (CSAR without TOSCA-Metadata directory)
	SOL004_CHANGE_LOG = "ChangeLog.txt"
	SOL004_TESTS      = "Tests"
	SOL004_LICENSES   = "Licenses"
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

// Table 4.3.2-1 note 4: without compatible_specification_versions "it shall be assumed that the
// package conforms to some previous version of the present document, i.e. a version prior to
// 2.7.1 and the package shall be considered valid". Prior to 2.7.1 (e.g. V2.6.1), table 4.3.2-1
// only had these names.
var sol004LegacyManifestMetadataNames = []string{
	"vnf_provider_id",
	"vnf_product_name",
	"vnf_release_date_time",
	"vnf_package_version",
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

// IETF RFC 3339 clause 5.6 (date-time); the separator may also be a space (see the note there)
var rfc3339Re = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt ]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?([Zz]|[+-]([0-9]{2}):([0-9]{2}))$`)

// Whether the TOSCA.meta declares a VNF package (SOL004 clause 4.1.2.3, including the deprecated
// keynames, in any block)
func IsSOL004(meta *Meta) bool {
	if meta == nil {
		return false
	}
	blocks := append([]map[string]string{meta.Keys}, meta.Blocks...)
	for _, block := range blocks {
		for _, name := range sol004Entries {
			if _, ok := block[name]; ok {
				return true
			}
			if _, ok := block[strings.TrimPrefix(name, "ETSI-")]; ok {
				return true
			}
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
// SwImage
//

// A tosca.artifacts.nfv.SwImage artifact of the VNFD (ETSI GS NFV-SOL 001) with its "checksum"
// property
type SwImage struct {
	Name      string
	Path      string // in the archive
	Algorithm string
	Hash      string
}

//
// SOL004Problem
//

type SOL004Problem struct {
	// Path in the archive, or empty for the archive itself
	Path    string
	Row     int
	Message string
	// Whether the path is in the VNF package zip file of option 2 (SOL004 clause 5.1) rather than
	// in the CSAR
	Outer bool
}

//
// SOL004Check
//

type SOL004Check struct {
	// Nil if the CSAR does not have a TOSCA-Metadata directory
	Meta *Meta
	// Path in the archive of the main TOSCA definitions YAML file; used for the names of the
	// manifest and certificate files if the CSAR does not have a TOSCA-Metadata directory
	EntryDefinitions string
	// The metadata of the main TOSCA definitions YAML file, nil if unknown
	TemplateMetadata map[string]string
	// URLs of the artifacts declared in the VNFD that are not in the archive
	ExternalArtifacts []string
	// URLs of other files referenced from the package that are not in the archive (e.g. imports)
	ExternalFiles []string
	SwImages      []SwImage
	VNFs          []VNF
	// Set if the CSAR is in a VNF package zip file of option 2 (SOL004 clause 5.1)
	Signed *SignedPackage
	// Opens external files for verifying their digests; nil to use HTTP(S)
	Fetch func(context contextpkg.Context, url string) (io.ReadCloser, error)

	context  contextpkg.Context
	problems []SOL004Problem
	// More than one entry if the archive has entries with the same name
	files  map[string][]*zip.File
	paths  []string
	hashes map[string][]byte

	manifestPath    string
	changeLogPath   string
	certificatePath string
}

func (self *SOL004Check) report(path string, row int, format string, arg ...any) {
	self.problems = append(self.problems, SOL004Problem{Path: path, Row: row, Message: fmt.Sprintf(format, arg...)})
}

// Returns all problems found in the CSAR at csarUrl
func (self *SOL004Check) Check(context contextpkg.Context, csarUrl exturl.URL, format string) []SOL004Problem {
	self.context = context
	self.hashes = make(map[string][]byte)

	if self.Signed != nil {
		self.problems = append(self.problems, self.Signed.Check(context)...)
	}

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

	self.files = make(map[string][]*zip.File)
	for _, file := range zipReader.ZipReader.File {
		if !strings.HasSuffix(file.Name, "/") {
			if _, ok := self.files[file.Name]; !ok {
				self.paths = append(self.paths, file.Name)
			} else {
				// Consumers may read either entry, so all of them are checked
				log.Warningf("VNF package has more than one entry named %q", file.Name)
			}
			self.files[file.Name] = append(self.files[file.Name], file)
		}
	}
	sort.Strings(self.paths)

	if self.Meta != nil {
		self.checkMeta()
	} else {
		self.checkFixedNames()
	}
	certificate := self.checkCertificateFile()

	var manifest_ *manifest
	if self.manifestPath != "" {
		if manifest_ = self.readManifest(self.manifestPath); manifest_ != nil {
			self.checkManifest(manifest_, certificate)
		}
	}

	self.checkArtifactSignatures(manifest_, certificate)
	self.checkSwImages()

	return self.problems
}

// SOL004 clause 4.1.2.3 and clauses 4.3.2 to 4.3.6
func (self *SOL004Check) checkMeta() {
	// The keynames shall be located in block_0
	for index, block := range self.Meta.Blocks {
		for _, name := range sol004Entries {
			for _, name_ := range []string{name, strings.TrimPrefix(name, "ETSI-")} {
				if _, ok := block[name_]; ok {
					self.report(TOSCA_META_PATH, -1, "%q is not located in block_0 of TOSCA.meta but in block %d (ETSI GS NFV-SOL 004 clause 4.1.2.3)", name_, index+1)
				}
			}
		}
	}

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

	inOtherBlock := func(name string) bool {
		for _, block := range self.Meta.Blocks {
			if _, ok := block[name]; ok {
				return true
			}
			if _, ok := block[strings.TrimPrefix(name, "ETSI-")]; ok {
				return true
			}
		}
		return false
	}

	for _, name := range []string{SOL004_ENTRY_MANIFEST, SOL004_ENTRY_CHANGE_LOG, SOL004_ENTRY_LICENSES} {
		if _, ok := get(name); !ok && !inOtherBlock(name) {
			self.report(TOSCA_META_PATH, -1, "TOSCA.meta does not contain required %q (ETSI GS NFV-SOL 004 clause 4.1.2.3)", name)
		}
	}

	if value, ok := get(SOL004_ENTRY_MANIFEST); ok {
		self.manifestPath = self.findFile(SOL004_ENTRY_MANIFEST, value, "4.3.2")
	}

	if value, ok := get(SOL004_ENTRY_CHANGE_LOG); ok {
		self.changeLogPath = self.findFile(SOL004_ENTRY_CHANGE_LOG, value, "4.3.3")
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
		self.certificatePath = self.findFile(SOL004_ENTRY_CERTIFICATE, value, "4.3.6")
	}
}

// SOL004 clauses 4.1.1, 4.1.3 and 4.3.2 to 4.3.6 for a CSAR without TOSCA-Metadata directory
func (self *SOL004Check) checkFixedNames() {
	if self.EntryDefinitions == "" {
		self.report("", -1, "VNF package has neither a TOSCA-Metadata directory nor a single yaml file at the root of the archive (ETSI GS NFV-SOL 004 clause 4.1.1)")
		return
	}

	if self.TemplateMetadata != nil {
		for _, name := range []string{"template_name", "template_version"} {
			if _, ok := self.TemplateMetadata[name]; !ok {
				self.report(self.EntryDefinitions, -1, "main TOSCA definitions YAML file does not contain metadata %q (ETSI GS NFV-SOL 004 clause 4.1.1)", name)
			}
		}
		if value, ok := self.TemplateMetadata["template_version"]; ok && (value != "1.1") {
			self.report(self.EntryDefinitions, -1, "main TOSCA definitions YAML file metadata \"template_version\" is not \"1.1\": %q (ETSI GS NFV-SOL 004 clause 4.1.3)", value)
		}
	}

	stem := strings.TrimSuffix(self.EntryDefinitions, pathpkg.Ext(self.EntryDefinitions))

	if _, ok := self.files[stem+".mf"]; ok {
		self.manifestPath = stem + ".mf"
	} else {
		self.report("", -1, "manifest file not found at the root of the archive: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", stem+".mf")
	}

	if _, ok := self.files[SOL004_CHANGE_LOG]; ok {
		self.changeLogPath = SOL004_CHANGE_LOG
	} else {
		self.report("", -1, "change history file not found at the root of the archive: %q (ETSI GS NFV-SOL 004 clause 4.3.3)", SOL004_CHANGE_LOG)
	}

	// Tests are optional ("should", SOL004 clause 4.3.4)

	if self.countDirectory(SOL004_LICENSES) == 0 {
		self.report("", -1, "licensing information directory not found at the root of the archive: %q (ETSI GS NFV-SOL 004 clause 4.3.5)", SOL004_LICENSES)
	}

	if _, ok := self.files[stem+".cert"]; ok {
		self.certificatePath = stem + ".cert"
	}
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
	if self.certificatePath == "" {
		return ""
	}
	if self.checkCertificate(self.certificatePath, "4.3.6 and 5.2") {
		return self.certificatePath
	}
	return ""
}

// Whether all entries of the file contain an X.509 certificate; reports if not
func (self *SOL004Check) checkCertificate(path string, clauses string) bool {
	ok := true
	if err := self.eachEntry(path, func(data []byte) {
		if !hasCertificate(data) {
			self.report(path, -1, "certificate file does not contain an X.509 certificate (ETSI GS NFV-SOL 004 clauses %s)", clauses)
			ok = false
		}
	}); err != nil {
		self.report(path, -1, "could not read certificate file: %s", err.Error())
		return false
	}
	return ok
}

// Whether all entries of the file are signature containers; reports if not. Returns whether they
// include a certificate.
func (self *SOL004Check) checkSignatureFile(path string, clause string) (bool, bool) {
	ok := true
	certificate := true
	if err := self.eachEntry(path, func(data []byte) {
		if hasCertificate_, err := parseSignatureFile(data); err != nil {
			self.report(path, -1, "signature file is not a CMS or PKCS#7 signature: %s (ETSI GS NFV-SOL 004 clause %s)", err.Error(), clause)
			ok = false
		} else if !hasCertificate_ {
			certificate = false
		}
	}); err != nil {
		self.report(path, -1, "could not read signature file: %s", err.Error())
		return false, false
	}
	return ok, ok && certificate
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
	required := sol004RequiredManifestMetadataNames
	if _, ok := manifest.Metadata["compatible_specification_versions"]; !ok {
		required = sol004LegacyManifestMetadataNames
		log.Infof("manifest metadata does not contain \"compatible_specification_versions\": assuming a VNF package conforming to a version of ETSI GS NFV-SOL 004 prior to 2.7.1 (table 4.3.2-1 note 4)")
	}
	for _, name := range required {
		if _, ok := manifest.Metadata[name]; !ok {
			self.report(path, -1, "manifest metadata does not contain required %q (ETSI GS NFV-SOL 004 clause 4.3.2)", name)
		}
	}
	if entry, ok := manifest.Metadata["vnf_release_date_time"]; ok {
		if !isRFC3339DateTime(entry.Value) {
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

	// The non-MANO artifact sets also list files (they are required in the blocks only in option 1,
	// see below)
	listed := make(map[string]bool)
	for source := range sources {
		listed[source] = true
	}
	for _, set := range manifest.NonManoSets {
		for _, source := range set.Sources {
			listed[cleanPath(source.Value)] = true
		}
	}

	for _, path_ := range self.paths {
		if path_ == path {
			// The manifest file itself may be included in the list
			continue
		}
		if !listed[path_] {
			self.report(path, -1, "manifest does not list file contained in the package: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", path_)
		}
	}
	referenced := make(map[string]bool)
	for _, url := range append(append([]string(nil), self.ExternalArtifacts...), self.ExternalFiles...) {
		if !referenced[url] {
			referenced[url] = true
			external = true
			if !listed[url] {
				self.report(path, -1, "manifest does not list file referenced from the package: %q (ETSI GS NFV-SOL 004 clause 4.3.2)", url)
			}
		}
	}

	// Option 2 (SOL004 clause 5.1) is not possible with external files
	option1 := digests && ((self.Signed == nil) || external)

	if digests {
		for _, block := range manifest.Blocks {
			if !option1 && (block.Hash == nil) && (block.Algorithm == nil) {
				// Option 2: digests are not required, but those included are verified (SOL004 clause 5.2)
				continue
			}
			// Option 1 (SOL004 clause 5.1): each block shall contain a digest
			self.checkDigest(path, block)
		}
	} else if external {
		self.report(path, -1, "manifest does not contain digests although the package refers to external files (ETSI GS NFV-SOL 004 clauses 4.3.2 and 5.1)")
	} else if self.Signed == nil {
		self.report(path, -1, "manifest does not contain digests (option 1), and the CSAR is not delivered in a zip file with a signature of the complete CSAR (option 2) (ETSI GS NFV-SOL 004 clauses 4.3.2 and 5.1)")
	}

	if (self.Signed != nil) && external {
		self.report(path, -1, "the complete CSAR is signed (option 2), but the package refers to external files (ETSI GS NFV-SOL 004 clause 5.1)")
	}

	// Signatures and certificates of external artifacts (SOL004 clause 5.4)
	for _, block := range manifest.Blocks {
		if isURI(block.Source.Value) {
			signatureCertificate := false
			if block.Signature == nil {
				self.report(path, block.Source.Row, "manifest block of external artifact %q does not contain \"Signature\" (ETSI GS NFV-SOL 004 clause 5.4)", block.Source.Value)
			} else if signature := cleanPath(block.Signature.Value); !self.has(signature) {
				self.report(path, block.Signature.Row, "manifest \"Signature\" not found in archive: %q (ETSI GS NFV-SOL 004 clause 5.4)", block.Signature.Value)
			} else {
				var ok bool
				if ok, signatureCertificate = self.checkSignatureFile(signature, "5.4"); !ok {
					// Reported
					signatureCertificate = true
				}
			}
			blockCertificate := false
			if block.Cert != nil {
				if cert := cleanPath(block.Cert.Value); !self.has(cert) {
					self.report(path, block.Cert.Row, "manifest \"Certificate\" not found in archive: %q (ETSI GS NFV-SOL 004 clause 5.4)", block.Cert.Value)
				} else {
					self.checkCertificate(cert, "5.4")
				}
				// Reported if not found or invalid
				blockCertificate = true
			}
			if (block.Signature != nil) && self.has(cleanPath(block.Signature.Value)) && !blockCertificate && !signatureCertificate && (certificate == "") {
				self.report(path, block.Source.Row, "no X.509 certificate for external artifact %q (ETSI GS NFV-SOL 004 clause 5.4)", block.Source.Value)
			}
		} else {
			for _, entry := range []*manifestEntry{block.Signature, block.Cert} {
				if entry != nil {
					if !self.has(cleanPath(entry.Value)) {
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
			if !self.has(source_) {
				self.report(path, source.Row, "non-MANO artifact not found in archive: %q (ETSI GS NFV-SOL 004 clause 4.3.7)", source.Value)
			} else if _, ok := sources[source_]; !ok && option1 {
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

	if option1 && (certificate == "") && !cmsCertificate {
		// Option 1 (SOL004 clauses 5.1 and 5.2)
		self.report(path, -1, "package does not include an X.509 certificate, neither in a certificate file nor in the manifest signature (ETSI GS NFV-SOL 004 clauses 4.3.6 and 5.2)")
	}

	// Change history (SOL004 clause 4.3.3): "All the changes in the VNF package shall be versioned,
	// tracked and inventoried in the change history file", so the change history file must have an
	// entry for this version of the package
	if entry, ok := manifest.Metadata["vnf_package_version"]; ok && (entry.Value != "") && (self.changeLogPath != "") {
		if err := self.eachEntry(self.changeLogPath, func(data []byte) {
			if !containsVersion(data, entry.Value) {
				self.report(self.changeLogPath, -1, "change history file does not have an entry for vnf_package_version %q (ETSI GS NFV-SOL 004 clause 4.3.3)", entry.Value)
			}
		}); err != nil {
			self.report(self.changeLogPath, -1, "could not read change history file: %s", err.Error())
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
	if block.Hash == nil {
		if block.Algorithm == nil {
			self.report(path, block.Source.Row, "manifest block of %q does not contain \"Algorithm\" (ETSI GS NFV-SOL 004 clause 5.3)", block.Source.Value)
		}
		self.report(path, block.Source.Row, "manifest block of %q does not contain \"Hash\" (ETSI GS NFV-SOL 004 clause 5.3)", block.Source.Value)
		return
	}

	hashValue := block.Hash.Value
	var algorithm string
	if block.Algorithm != nil {
		algorithm = block.Algorithm.Value
		// The hash may also indicate the algorithm
		if prefix, value, ok := strings.Cut(hashValue, ":"); ok && strings.EqualFold(prefix, algorithm) {
			hashValue = value
		}
	} else if prefix, value, ok := strings.Cut(hashValue, ":"); ok {
		// "Including the hash algorithm is optional if it is indicated in the attribute containing
		// the hash"
		algorithm = prefix
		hashValue = value
	} else {
		self.report(path, block.Source.Row, "manifest block of %q does not contain \"Algorithm\", and \"Hash\" does not indicate it (ETSI GS NFV-SOL 004 clause 5.3)", block.Source.Value)
		return
	}

	row := block.Hash.Row
	if block.Algorithm != nil {
		row = block.Algorithm.Row
	}
	newHash := newSOL004Hash(algorithm)
	if newHash == nil {
		self.report(path, row, "manifest \"Algorithm\" is not \"sha-256\" or \"sha-512\": %q (ETSI GS NFV-SOL 004 clause 5.3)", algorithm)
		return
	}

	expected, err := hex.DecodeString(strings.TrimSpace(hashValue))
	if (err != nil) || (len(expected) != newHash().Size()) {
		self.report(path, block.Hash.Row, "manifest \"Hash\" is not a hexadecimal %s digest: %q (ETSI GS NFV-SOL 004 clause 5.3)", algorithm, block.Hash.Value)
		return
	}

	if isURI(block.Source.Value) {
		self.checkExternalDigest(path, block, newHash(), expected)
		return
	}

	source := cleanPath(block.Source.Value)
	if !self.has(source) {
		// Reported
		return
	}
	digests, err := self.digests(source, strings.ToLower(algorithm), newHash)
	if err != nil {
		self.report(path, block.Source.Row, "could not read %q: %s", block.Source.Value, err.Error())
		return
	}
	for _, digest := range digests {
		if !bytes.Equal(digest, expected) {
			self.report(path, block.Hash.Row, "manifest \"Hash\" of %q does not match its content (ETSI GS NFV-SOL 004 clauses 4.3.2 and 5.2)", block.Source.Value)
			break
		}
	}
}

// "A consumer of the VNF package shall verify the digests in the manifest file by computing the
// actual digests" (SOL004 clause 5.2). A file that cannot be fetched (e.g. without network access)
// is not a problem of the package, so it is only logged.
func (self *SOL004Check) checkExternalDigest(path string, block *manifestBlock, hash_ hash.Hash, expected []byte) {
	url := block.Source.Value
	fetch := self.Fetch
	if fetch == nil {
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			log.Warningf("cannot verify the digest of external artifact %q: unsupported URI scheme", url)
			return
		}
		fetch = fetchHTTP
	}

	reader, err := fetch(self.context, url)
	if err != nil {
		log.Warningf("cannot verify the digest of external artifact %q: %s", url, err.Error())
		return
	}
	defer reader.Close()
	if _, err := io.Copy(hash_, reader); err != nil {
		log.Warningf("cannot verify the digest of external artifact %q: %s", url, err.Error())
		return
	}
	if !bytes.Equal(hash_.Sum(nil), expected) {
		self.report(path, block.Hash.Row, "manifest \"Hash\" of external artifact %q does not match its content (ETSI GS NFV-SOL 004 clauses 4.3.2 and 5.2)", url)
	}
}

func fetchHTTP(context contextpkg.Context, url string) (io.ReadCloser, error) {
	if context == nil {
		context = contextpkg.Background()
	}
	request, err := http.NewRequestWithContext(context, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 5 * time.Minute}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("HTTP status %s", response.Status)
	}
	return response.Body, nil
}

// SOL004 clause 5.4
func (self *SOL004Check) checkArtifactSignatures(manifest *manifest, certificate string) {
	signatureSchemes := make(map[string]string)
	certificateSchemes := make(map[string]string)

	// All artifacts shall be signed individually (SOL004 clause 5.4). An artifact is any file of the
	// package: table 5.2-1 has a "digest per artifact" where clause 5.2 has a digest for "each
	// individual file", and clause 4.1.2.3 calls the files of clauses 4.3.2 to 4.3.6 artifacts
	// (see also the examples of annex A, which sign the TOSCA.meta file and the VNFD too). Not
	// signed individually are the manifest file (it is signed itself, SOL004 clause 5.3), the
	// signature files and the certificate files.
	if self.Meta != nil {
		for _, block := range self.Meta.Blocks {
			if name, ok := block["Name"]; ok {
				if path := cleanPath(name); !self.has(path) {
					self.report(TOSCA_META_PATH, -1, "TOSCA.meta block declares a file that is not in the archive: %q (TOSCA-Simple-Profile-YAML-v1.1 clause 6.2)", name)
				}
			}
		}
	}

	notArtifacts := map[string]bool{self.manifestPath: true, self.certificatePath: true}
	if manifest != nil {
		for _, block := range manifest.Blocks {
			for _, entry := range []*manifestEntry{block.Signature, block.Cert} {
				if entry != nil {
					notArtifacts[cleanPath(entry.Value)] = true
				}
			}
		}
	}

	var artifacts []string
	for _, path := range self.paths {
		if !notArtifacts[path] && !isSignatureOrCertificateFile(path) {
			artifacts = append(artifacts, path)
		}
	}

	for _, artifact := range artifacts {
		if !self.has(artifact) {
			// Reported by the TOSCA parser or above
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
						signatureSchemes["keep"] = path
					}
					break
				} else if (stem != base) && strings.HasPrefix(b, stem+".sig.") && (len(b) > len(stem+".sig.")) {
					signature = path
					signatureSchemes["omit"] = path
					break
				}
			}
		}

		if signature == "" {
			self.report(artifact, -1, "artifact is not signed: no sibling signature file such as %q (ETSI GS NFV-SOL 004 clause 5.4)", base+".sig.cms")
			continue
		}

		ok, signatureCertificate := self.checkSignatureFile(signature, "5.4")
		if !ok {
			continue
		}

		// Alternative 1a
		if self.has(dir + base + ".cert") {
			if stem != base {
				certificateSchemes["keep"] = dir + base + ".cert"
			}
			self.checkCertificate(dir+base+".cert", "5.4")
			continue
		}
		if (stem != base) && self.has(dir+stem+".cert") {
			certificateSchemes["omit"] = dir + stem + ".cert"
			self.checkCertificate(dir+stem+".cert", "5.4")
			continue
		}

		// Alternatives 1b and 2
		if signatureCertificate || (certificate != "") {
			continue
		}
		self.report(artifact, -1, "no X.509 certificate for artifact: neither a sibling certificate file, nor in signature file %q, nor a certificate for all artifacts (ETSI GS NFV-SOL 004 clauses 4.3.6 and 5.4)", signature)
	}

	if (signatureSchemes["keep"] != "") && (signatureSchemes["omit"] != "") {
		self.report("", -1, "more than one signature file naming scheme is used: %q and %q (ETSI GS NFV-SOL 004 clause 5.4)", signatureSchemes["keep"], signatureSchemes["omit"])
	}
	if (certificateSchemes["keep"] != "") && (certificateSchemes["omit"] != "") {
		self.report("", -1, "more than one certificate file naming scheme is used: %q and %q (ETSI GS NFV-SOL 004 clause 5.4)", certificateSchemes["keep"], certificateSchemes["omit"])
	}
}

// The "checksum" property of tosca.artifacts.nfv.SwImage artifacts (ETSI GS NFV-SOL 001,
// tosca.datatypes.nfv.ChecksumData)
func (self *SOL004Check) checkSwImages() {
	for _, swImage := range self.SwImages {
		path := cleanPath(swImage.Path)
		if (swImage.Algorithm == "") || (swImage.Hash == "") || !self.has(path) {
			continue
		}
		algorithm := strings.ToLower(swImage.Algorithm)
		newHash := newSOL001Hash(algorithm)
		if newHash == nil {
			log.Warningf("cannot verify the checksum of software image artifact %q: unsupported algorithm %q", swImage.Name, swImage.Algorithm)
			continue
		}
		expected, err := hex.DecodeString(strings.TrimSpace(swImage.Hash))
		if (err != nil) || (len(expected) != newHash().Size()) {
			self.report(path, -1, "\"checksum\" of software image artifact %q is not a hexadecimal %s hash: %q (ETSI GS NFV-SOL 001, tosca.datatypes.nfv.ChecksumData)", swImage.Name, swImage.Algorithm, swImage.Hash)
			continue
		}
		digests, err := self.digests(path, algorithm, newHash)
		if err != nil {
			self.report(path, -1, "could not read %q: %s", path, err.Error())
			continue
		}
		for _, digest := range digests {
			if !bytes.Equal(digest, expected) {
				self.report(path, -1, "\"checksum\" of software image artifact %q does not match its content (ETSI GS NFV-SOL 001, tosca.datatypes.nfv.ChecksumData)", swImage.Name)
				break
			}
		}
	}
}

// Digests of all entries of the file (cached)
func (self *SOL004Check) digests(path string, algorithm string, newHash func() hash.Hash) ([][]byte, error) {
	var digests [][]byte
	for index, file := range self.files[path] {
		key := algorithm + "\x00" + strconv.Itoa(index) + "\x00" + path
		if digest, ok := self.hashes[key]; ok {
			digests = append(digests, digest)
			continue
		}
		reader, err := file.Open()
		if err != nil {
			return nil, err
		}
		hash_ := newHash()
		_, err = io.Copy(hash_, reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		digest := hash_.Sum(nil)
		self.hashes[key] = digest
		digests = append(digests, digest)
	}
	return digests, nil
}

func (self *SOL004Check) has(path string) bool {
	_, ok := self.files[path]
	return ok
}

// Reads the first entry of the file
func (self *SOL004Check) readFile(path string) ([]byte, error) {
	if files, ok := self.files[path]; ok {
		return readZipFile(files[0])
	}
	return nil, fmt.Errorf("path %q not found in archive", path)
}

// Calls f for each entry of the file
func (self *SOL004Check) eachEntry(path string, f func([]byte)) error {
	files, ok := self.files[path]
	if !ok {
		return fmt.Errorf("path %q not found in archive", path)
	}
	for _, file := range files {
		data, err := readZipFile(file)
		if err != nil {
			return err
		}
		f(data)
	}
	return nil
}

func readZipFile(file *zip.File) ([]byte, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// Utils

// SOL004 clause 5.3
func newSOL004Hash(algorithm string) func() hash.Hash {
	switch strings.ToLower(algorithm) {
	case "sha-256":
		return sha256.New
	case "sha-512":
		return sha512.New
	}
	return nil
}

// IANA hash function textual names
func newSOL001Hash(algorithm string) func() hash.Hash {
	switch strings.ToLower(algorithm) {
	case "sha-224":
		return sha256.New224
	case "sha-256":
		return sha256.New
	case "sha-384":
		return sha512.New384
	case "sha-512":
		return sha512.New
	}
	return nil
}

func isRFC3339DateTime(value string) bool {
	match := rfc3339Re.FindStringSubmatch(value)
	if match == nil {
		return false
	}
	number := func(index int) int {
		n, _ := strconv.Atoi(match[index])
		return n
	}
	year, month, day := number(1), number(2), number(3)
	hour, minute, second := number(4), number(5), number(6)
	if (month < 1) || (month > 12) || (day < 1) {
		return false
	}
	// The day after the last day of the month normalizes to day 1
	if time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC).Day() != day {
		return false
	}
	// Second 60 is a leap second
	if (hour > 23) || (minute > 59) || (second > 60) {
		return false
	}
	if match[9] != "" {
		if (number(9) > 23) || (number(10) > 59) {
			return false
		}
	}
	return true
}

// Whether the version appears in the text as a whole number, e.g. "1.0" in "v1.0:" and "Release1.0"
// but not in "11.0" or "1.0.1" (SOL004 clause 4.3.3 does not prescribe a format)
func containsVersion(text []byte, version string) bool {
	re, err := regexp.Compile(`(^|[^0-9.])` + regexp.QuoteMeta(version) + `($|[^0-9.]|\.($|[^0-9]))`)
	if err != nil {
		return bytes.Contains(text, []byte(version))
	}
	return re.Match(text)
}

var signatureFileRe = regexp.MustCompile(`\.sig\.[^./]+$`)

// Whether the file is a signature file or a certificate file by its name (SOL004 clauses 4.3.6 and
// 5.4)
func isSignatureOrCertificateFile(path string) bool {
	return signatureFileRe.MatchString(path) || strings.HasSuffix(path, ".cert")
}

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
