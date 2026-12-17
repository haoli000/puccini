package parser

import (
	contextpkg "context"
	"fmt"
	"strings"

	"github.com/tliron/exturl"
	"github.com/tliron/go-puccini/normal"
	"github.com/tliron/go-puccini/tosca/csar"
	"github.com/tliron/go-puccini/tosca/parsing"
)

const VNF_NODE_TYPE = "tosca.nodes.nfv.VNF"

// Package-level checks that go beyond TOSCA, currently those of a VNF package according to ETSI GS
// NFV-SOL 004. They apply only if the root is a CSAR that declares itself to be a VNF package (see
// [csar.IsSOL004]). The normal service template may be nil, in which case the VNFD values are not
// compared with the manifest.
func (self *Context) CheckPackage(context contextpkg.Context, serviceTemplate *normal.ServiceTemplate) {
	if (self.CSAR == nil) || !csar.IsSOL004(self.CSAR.Meta) {
		return
	}

	check := csar.SOL004Check{Meta: self.CSAR.Meta}
	if serviceTemplate != nil {
		check.VNFs = getVNFs(serviceTemplate)
	}
	if self.Root != nil {
		check.Artifacts, check.ExternalArtifacts = self.packageArtifacts(context)
	}

	problems := self.GetProblems()
	for _, problem := range check.Check(context, self.CSAR.URL, self.CSAR.Format) {
		section := self.CSAR.URL.String()
		if problem.Path != "" {
			if url, _, err := csar.NewURL(self.CSAR.URL, self.CSAR.Format, problem.Path); err == nil {
				section = url.String()
			}
		}
		problems.ReportFull(1, section, "", problem.Message, problem.Row, -1)
	}
}

type packageArtifact interface {
	GetPackageArtifact(context contextpkg.Context) (exturl.URL, string, bool)
}

// Returns the paths in the CSAR of the artifacts (of node templates and types), and the URLs of
// the artifacts that are not in it
func (self *Context) packageArtifacts(context contextpkg.Context) ([]string, []string) {
	var prefix string
	if url, _, err := csar.NewURL(self.CSAR.URL, self.CSAR.Format, ""); err == nil {
		prefix = url.String()
	}

	var artifacts, externalArtifacts []string
	self.TraverseEntities(logPackage, nil, func(entityPtr parsing.EntityPtr) bool {
		if artifact, ok := entityPtr.(packageArtifact); ok {
			if url, file, inRepository := artifact.GetPackageArtifact(context); url != nil {
				url_ := url.String()
				if (prefix != "") && strings.HasPrefix(url_, prefix) {
					artifacts = append(artifacts, strings.TrimPrefix(url_, prefix))
				} else if isExternal(url_) {
					externalArtifacts = append(externalArtifacts, url_)
				}
			} else if (file != "") && !inRepository && !isExternal(file) {
				// The file could not be resolved relative to its document (already reported as a
				// problem), but it is still an artifact of the package if found relative to the
				// root of the archive
				artifacts = append(artifacts, file)
			}
		}
		return true
	})
	return artifacts, externalArtifacts
}

func isExternal(url string) bool {
	return strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://")
}

func getVNFs(serviceTemplate *normal.ServiceTemplate) []csar.VNF {
	var vnfs []csar.VNF
	for name, nodeTemplate := range serviceTemplate.NodeTemplates {
		if _, ok := nodeTemplate.Types[VNF_NODE_TYPE]; !ok {
			continue
		}

		vnf := csar.VNF{Name: name, Properties: make(map[string]string)}
		for _, property := range []string{"descriptor_id", "provider", "product_name", "software_version", "descriptor_version"} {
			if primitive, ok := nodeTemplate.Properties[property].(*normal.Primitive); ok && (primitive.Primitive != nil) {
				vnf.Properties[property] = fmt.Sprintf("%v", primitive.Primitive)
			}
		}
		if list, ok := nodeTemplate.Properties["vnfm_info"].(*normal.List); ok {
			vnfmInfo := make([]string, 0, len(list.Entries))
			for _, entry := range list.Entries {
				if primitive, ok := entry.(*normal.Primitive); ok && (primitive.Primitive != nil) {
					vnfmInfo = append(vnfmInfo, fmt.Sprintf("%v", primitive.Primitive))
				} else {
					vnfmInfo = nil
					break
				}
			}
			vnf.VnfmInfo = vnfmInfo
		}
		vnfs = append(vnfs, vnf)
	}
	return vnfs
}
