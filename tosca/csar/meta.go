package csar

import (
	"bufio"
	"bytes"
	contextpkg "context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tliron/commonlog"
	"github.com/tliron/exturl"
	"github.com/tliron/go-kutil/util"
)

const TOSCA_META_PATH = "TOSCA-Metadata/TOSCA.meta"

// Version 1.1 adds "Other-Definitions"
var MetaVersions = []Version{{1, 0}, {1, 1}}

var CsarVersions = []Version{{1, 1}}

//
// Meta
//

// See:
//   https://docs.oasis-open.org/tosca/TOSCA-Simple-Profile-YAML/v1.3/TOSCA-Simple-Profile-YAML-v1.3.html#_Toc302251718
//   https://docs.oasis-open.org/tosca/TOSCA-Simple-Profile-YAML/v1.2/TOSCA-Simple-Profile-YAML-v1.2.html#_Toc528072959
//   https://docs.oasis-open.org/tosca/TOSCA-Simple-Profile-YAML/v1.1/TOSCA-Simple-Profile-YAML-v1.1.html#_Toc489606742
//   https://docs.oasis-open.org/tosca/TOSCA/v1.0/TOSCA-v1.0.html#_Toc356403711

type Meta struct {
	Version          *Version `yaml:"version" json:"version"`
	CsarVersion      *Version `yaml:"csarVersion" json:"csarVersion"`
	CreatedBy        string   `yaml:"createdBy" json:"createdBy"`
	EntryDefinitions string   `yaml:"entryDefinitions" json:"entryDefinitions"`
	OtherDefinitions []string `yaml:"otherDefinitions" json:"otherDefinitions"`

	// All the keynames of block_0 as read, including extensions such as those of ETSI GS NFV-SOL 004
	Keys map[string]string `yaml:"-" json:"-"`
	// The keynames of the blocks after block_0 (separated by empty lines), e.g. the "Name" blocks
	// that declare artifacts (TOSCA-Simple-Profile-YAML-v1.1 @ 6.2)
	Blocks []map[string]string `yaml:"-" json:"-"`
}

func NewMeta() *Meta {
	return &Meta{
		Version:     &Version{1, 1},
		CsarVersion: &Version{1, 1},
		CreatedBy:   "puccini-tosca",
	}
}

func NewMetaFor(context contextpkg.Context, csarUrl exturl.URL, format string) (*Meta, error) {
	if format == "" {
		format = csarUrl.Format()
	}

	if path, err := GetRootPath(context, csarUrl, format); err == nil {
		meta := NewMeta()
		meta.EntryDefinitions = path
		return meta, nil
	} else {
		return nil, err
	}
}

// Returns all the problems found in TOSCA.meta (joined). The returned meta is non-nil if the file
// could be read, and then holds whatever fields could be parsed.
func ReadMeta(reader io.Reader) (*Meta, error) {
	map_, blocks, errs := parseMeta(reader)
	if map_ == nil {
		return nil, errors.Join(errs...)
	}

	errs = append(errs, requireMeta(map_, "TOSCA-Meta-File-Version", "CSAR-Version", "Created-By")...)

	self := Meta{Keys: make(map[string]string)}
	if len(blocks) > 0 {
		self.Keys = blocks[0]
		self.Blocks = blocks[1:]
	}

	if value, ok := map_["TOSCA-Meta-File-Version"]; ok {
		if version, err := ParseVersion(value); err != nil {
			errs = append(errs, err)
		} else if !hasVersionMeta(*version, MetaVersions) {
			errs = append(errs, fmt.Errorf("unsupported \"TOSCA-Meta-File-Version\" in TOSCA.meta: %s", version.String()))
		} else {
			self.Version = version
		}
	}

	if value, ok := map_["CSAR-Version"]; ok {
		if version, err := ParseVersion(value); err != nil {
			errs = append(errs, err)
		} else if !hasVersionMeta(*version, CsarVersions) {
			errs = append(errs, fmt.Errorf("unsupported \"CSAR-Version\" in TOSCA.meta: %s", version.String()))
		} else {
			self.CsarVersion = version
		}
	}

	self.CreatedBy = map_["Created-By"]
	self.EntryDefinitions = map_["Entry-Definitions"]

	if value, ok := map_["Other-Definitions"]; ok {
		// Added in TOSCA-Meta-File-Version 1.1
		var err error
		if self.OtherDefinitions, err = ParseStringList(value); err != nil {
			errs = append(errs, err)
		}
	}

	return &self, errors.Join(errs...)
}

// Returns a problem if TOSCA-Meta-File-Version does not suit the entry definitions, which are of
// the TOSCA version (the value of tosca_definitions_version).
//
// TOSCA-Simple-Profile-YAML-v1.3 clause 6.2 requires version 1.1. A VNF package, however, conforms
// to the CSAR format of TOSCA-Simple-Profile-YAML-v1.1 (ETSI GS NFV-SOL 004 clause 4.2), whose
// TOSCA.meta is of version 1.0 (as in the examples of ETSI GS NFV-SOL 004 clause 4.1.2.1), so it
// may use either version.
func (self *Meta) CheckVersion(toscaVersion string, vnfPackage bool) error {
	if (self.Version == nil) || vnfPackage {
		return nil
	}
	if (toscaVersion == "tosca_simple_yaml_1_3") && (*self.Version != (Version{1, 1})) {
		return fmt.Errorf("\"TOSCA-Meta-File-Version\" in TOSCA.meta is %s, but must be 1.1 for %s (TOSCA-Simple-Profile-YAML-v1.3 clause 6.2)", self.Version.String(), toscaVersion)
	}
	return nil
}

func ReadMetaFromPath(path string) (*Meta, error) {
	if file, err := os.Open(path); err == nil {
		return ReadMeta(file)
	} else {
		return nil, err
	}
}

func ReadMetaFromURL(context contextpkg.Context, csarUrl exturl.URL, format string) (*Meta, error) {
	if format == "" {
		format = csarUrl.Format()
	}

	if url, _, err := NewURL(csarUrl, format, TOSCA_META_PATH); err == nil {
		if reader, err := url.Open(context); err == nil {
			reader = util.NewContextualReadCloser(context, reader)
			defer commonlog.CallAndLogWarning(reader.Close, "csar.ReadMetaFromURL", log)
			return ReadMeta(reader)
		} else {
			return nil, err
		}
	} else {
		return nil, err
	}
}

// ([fmt.Stringer] interface)
func (self *Meta) String() string {
	var builder strings.Builder
	if err := self.Write(&builder); err == nil {
		return builder.String()
	} else {
		return ""
	}
}

func (self *Meta) ToBytes() ([]byte, error) {
	var buffer bytes.Buffer
	if err := self.Write(&buffer); err == nil {
		return buffer.Bytes(), nil
	} else {
		return nil, err
	}
}

func (self *Meta) Write(writer io.Writer) error {
	var err error
	if self.Version != nil {
		err = self.WriteField(writer, "TOSCA-Meta-File-Version", self.Version.String())
		if err != nil {
			return err
		}
	}
	if self.CsarVersion != nil {
		err = self.WriteField(writer, "CSAR-Version", self.CsarVersion.String())
		if err != nil {
			return err
		}
	}
	if self.CreatedBy != "" {
		err = self.WriteField(writer, "Created-By", self.CreatedBy)
		if err != nil {
			return err
		}
	}
	if self.EntryDefinitions != "" {
		err = self.WriteField(writer, "Entry-Definitions", self.EntryDefinitions)
		if err != nil {
			return err
		}
	}
	if len(self.OtherDefinitions) > 0 {
		err = self.WriteField(writer, "Other-Definitions", JoinStringList(self.OtherDefinitions))
		if err != nil {
			return err
		}
	}
	return nil
}

func (self *Meta) WriteField(writer io.Writer, name string, value string) error {
	_, err := io.WriteString(writer, fmt.Sprintf("%s: %s\n", name, value))
	return err
}

func JoinStringList(values []string) string {
	values_ := make([]string, len(values))
	for index, value := range values {
		value = strings.ReplaceAll(value, " ", "\\ ")
		values_[index] = strings.ReplaceAll(value, "\"", "\\\"")
	}
	return strings.Join(values_, " ")
}

func ParseStringList(value string) ([]string, error) {
	// Note: The TOSCA specification does not mention the possibility of escaping quotation marks,
	// but it should obviously be supported. So we are reserving backslashes for escaping.
	var entries []string
	var entry bytes.Buffer
	escaped := false
	spaced := false
	quoted := false

	for _, rune_ := range value {
		if escaped {
			escaped = false
			entry.WriteRune(rune_)
			continue
		}

		switch rune_ {
		case '\\':
			spaced = false
			escaped = true

		case ' ':
			// The spec says "a blank space", so we will treat multiple spaces as an error
			if spaced {
				return nil, fmt.Errorf("malformed string list, separator must be single space: %s", value)
			} else if quoted {
				entry.WriteRune(rune_)
			} else {
				spaced = true
				if entry_ := entry.String(); len(entry_) > 0 {
					entries = append(entries, entry_)
					entry.Reset()
				}
			}

		case '"':
			spaced = false
			if quoted {
				// End quote
				quoted = false
				if entry_ := entry.String(); len(entry_) > 0 {
					entries = append(entries, entry_)
					entry.Reset()
				}
			} else {
				// Start quote
				quoted = true
			}

		default:
			spaced = false
			entry.WriteRune(rune_)
		}
	}

	if escaped {
		return nil, fmt.Errorf("malformed string list, ends with a backslash: %s", value)
	}

	if spaced {
		return nil, fmt.Errorf("malformed string list, ends with a space: %s", value)
	}

	if quoted {
		return nil, fmt.Errorf("malformed string list, did not close quotation: %s", value)
	}

	// Last entry
	if entry_ := entry.String(); len(entry_) > 0 {
		entries = append(entries, entry_)
	}

	return entries, nil
}

// Utils

// Returns all the keynames (of all blocks), as well as the keynames of each block
func parseMeta(reader io.Reader) (map[string]string, []map[string]string, []error) {
	map_ := make(map[string]string)
	var blocks []map[string]string
	var block map[string]string
	var errs []error

	scanner := bufio.NewScanner(reader)

	var lineNumber uint
	var current string
	for scanner.Scan() {
		line := scanner.Text()
		lineNumber += 1

		// Empty lines reset current name and end the current block
		if line == "" {
			current = ""
			block = nil
			continue
		}

		// Lines beginning with space are appended to current name
		if strings.HasPrefix(line, " ") && (current != "") {
			map_[current] += line[1:]
			block[current] += line[1:]
			continue
		}

		if block == nil {
			block = make(map[string]string)
			blocks = append(blocks, block)
		}

		// Only the name must not contain a colon; the value may (TOSCA-v1.0 clause 16.2)
		split := strings.SplitN(line, ": ", 2)
		if (len(split) != 2) || (split[0] == "") || strings.Contains(split[0], ":") {
			errs = append(errs, fmt.Errorf("malformed line %d in TOSCA.meta: %s", lineNumber, line))
			current = ""
			continue
		}

		// New current name
		current = split[0]

		// Append to current
		map_[current] += split[1]
		block[current] += split[1]
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, append(errs, err)
	}

	return map_, blocks, errs
}

func requireMeta(data map[string]string, names ...string) []error {
	var errs []error
	for _, name := range names {
		if _, ok := data[name]; !ok {
			errs = append(errs, fmt.Errorf("TOSCA.meta does not contain required %q", name))
		}
	}
	return errs
}

func hasVersionMeta(version Version, versions []Version) bool {
	for _, version_ := range versions {
		if version == version_ {
			return true
		}
	}
	return false
}
