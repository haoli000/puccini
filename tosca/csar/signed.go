package csar

import (
	contextpkg "context"
	pathpkg "path"
	"strings"

	"github.com/tliron/exturl"
)

//
// SignedPackage
//

// A VNF package zip file in option 2 of ETSI GS NFV-SOL 004 V3.3.1 clause 5.1: "The VNF provider
// delivers one zip file consisting of the CSAR file, a signature file and a certificate file"
type SignedPackage struct {
	// The zip file
	URL exturl.URL
	// Path of the CSAR file in the zip file
	Name string

	archiveUrl exturl.URL
	// The CSAR file
	CSARURL exturl.URL
}

// Returns a SignedPackage if the zip archive at url is not itself a CSAR (it has neither a
// TOSCA-Metadata directory nor yaml files at its root), but contains a single CSAR file. The
// signature and certificate files are its siblings "in the same folder in the parent archive"
// (SOL004 clause 5.2), which need not be the root.
func DetectSignedPackage(context contextpkg.Context, url exturl.URL, format string) *SignedPackage {
	if format == "" {
		format = url.Format()
	}
	switch format {
	case "zip", "csar":
	default:
		return nil
	}

	// Nested zip URLs of a downloaded archive would deadlock in exturl (the download of the inner
	// archive happens while holding the lock needed to get the local path of the outer one), so we
	// use the local copy
	archiveUrl := url
	if _, ok := url.(*exturl.FileURL); !ok {
		path, err := url.Context().GetLocalPath(context, url)
		if err != nil {
			return nil
		}
		archiveUrl = url.Context().NewFileURL(path)
	}

	zipReader, err := exturl.NewZipURL("", archiveUrl).OpenArchive(context)
	if err != nil {
		return nil
	}
	defer zipReader.Close()

	var csars []string
	for _, file := range zipReader.ZipReader.File {
		name := file.Name
		if strings.HasPrefix(name, "TOSCA-Metadata/") {
			return nil
		}
		ext := strings.ToLower(pathpkg.Ext(name))
		if !strings.Contains(name, "/") && ((ext == ".yaml") || (ext == ".yml")) {
			return nil
		}
		if (ext == ".csar") && !strings.HasSuffix(name, "/") {
			csars = append(csars, name)
		}
	}

	if len(csars) != 1 {
		return nil
	}

	return &SignedPackage{
		URL:        url,
		Name:       csars[0],
		CSARURL:    exturl.NewZipURL(csars[0], archiveUrl),
		archiveUrl: archiveUrl,
	}
}

// SOL004 clauses 4.3.6, 5.1 and 5.2
func (self *SignedPackage) Check(context contextpkg.Context) []SOL004Problem {
	var problems []SOL004Problem
	report := func(path string, message string) {
		problems = append(problems, SOL004Problem{Path: path, Row: -1, Message: message, Outer: true})
	}

	archiveUrl := self.archiveUrl
	if archiveUrl == nil {
		archiveUrl = self.URL
	}
	zipReader, err := exturl.NewZipURL("", archiveUrl).OpenArchive(context)
	if err != nil {
		report("", "could not open VNF package zip file: "+err.Error())
		return problems
	}
	defer zipReader.Close()

	files := make(map[string][][]byte)
	stem := strings.TrimSuffix(self.Name, pathpkg.Ext(self.Name))
	signature := stem + ".cms"
	certificate := stem + ".cert"
	for _, file := range zipReader.ZipReader.File {
		if (file.Name == signature) || (file.Name == certificate) {
			data, err := readZipFile(file)
			if err != nil {
				report(file.Name, "could not read file: "+err.Error())
				continue
			}
			files[file.Name] = append(files[file.Name], data)
		}
	}

	signatureCertificate := true
	if signatures, ok := files[signature]; !ok {
		report("", "VNF package zip file does not contain the signature file of the CSAR: \""+signature+"\" (ETSI GS NFV-SOL 004 clauses 5.1 and 5.2)")
		signatureCertificate = false
	} else {
		for _, data := range signatures {
			if hasCertificate_, err := parseSignatureFile(data); err != nil {
				report(signature, "signature file of the CSAR is not a CMS signature: "+err.Error()+" (ETSI GS NFV-SOL 004 clause 5.2)")
			} else if !hasCertificate_ {
				signatureCertificate = false
			}
		}
	}

	if certificates, ok := files[certificate]; ok {
		for _, data := range certificates {
			if !hasCertificate(data) {
				report(certificate, "certificate file does not contain an X.509 certificate (ETSI GS NFV-SOL 004 clauses 4.3.6 and 5.2)")
			}
		}
	} else if !signatureCertificate {
		report("", "VNF package zip file does not contain the certificate file of the CSAR: \""+certificate+"\", and the certificate is not included in the signature file (ETSI GS NFV-SOL 004 clauses 4.3.6 and 5.2)")
	}

	return problems
}
