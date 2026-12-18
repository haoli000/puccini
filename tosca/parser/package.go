package parser

import (
	contextpkg "context"
	"fmt"
	"sort"
	"strings"

	"github.com/tliron/exturl"
	"github.com/tliron/go-puccini/normal"
	"github.com/tliron/go-puccini/tosca/csar"
	"github.com/tliron/go-puccini/tosca/grammars"
	"github.com/tliron/go-puccini/tosca/parsing"
)

const (
	VNF_NODE_TYPE          = "tosca.nodes.nfv.VNF"
	SW_IMAGE_ARTIFACT_TYPE = "tosca.artifacts.nfv.SwImage"
)

// Package-level checks that go beyond TOSCA, currently those of a VNF package according to ETSI GS
// NFV-SOL 004. They apply only if the root is a CSAR that declares itself to be a VNF package (see
// [csar.IsSOL004]), that is delivered in a VNF package zip file (option 2 of ETSI GS NFV-SOL 004
// clause 5.1), or if [Context.SOL004] is set. The normal service template may be nil, in which
// case the VNFD values are not compared with the manifest.
func (self *Context) CheckPackage(context contextpkg.Context, serviceTemplate *normal.ServiceTemplate) {
	if (self.CSAR == nil) || !self.isVNFPackage() {
		return
	}

	check := csar.SOL004Check{Meta: self.CSAR.Meta, Signed: self.CSAR.Signed}
	if self.CSAR.Meta == nil {
		if path, err := csar.GetRootPath(context, self.CSAR.URL, self.CSAR.Format); err == nil {
			check.EntryDefinitions = path
		}
	}
	if serviceTemplate != nil {
		if vnfd, ok := self.Root.EntityPtr.(sol001VNFD); ok {
			// Without Other-Definitions the VNFD is of the single deployment flavour design (ETSI GS
			// NFV-SOL 001 clause 6.11)
			vnfd.CheckSOL001VNFD((self.CSAR.Meta == nil) || (len(self.CSAR.Meta.OtherDefinitions) == 0))
			self.MergeProblems()
		}
		check.VNFs = getVNFs(serviceTemplate)
		check.TemplateMetadata = serviceTemplate.Metadata
		check.SwImages = self.getSwImages(serviceTemplate)
	}
	if (self.Root != nil) && (self.Root.EntityPtr != nil) {
		check.ExternalArtifacts = self.externalArtifacts(context)
		check.ExternalFiles = self.externalImports()
	}

	problems := self.GetProblems()
	for _, problem := range check.Check(context, self.CSAR.URL, self.CSAR.Format) {
		archiveUrl, format := self.CSAR.URL, self.CSAR.Format
		if problem.Outer {
			archiveUrl, format = self.CSAR.Signed.URL, self.CSAR.Signed.URL.Format()
		}
		section := archiveUrl.String()
		if problem.Path != "" {
			if url, _, err := csar.NewURL(archiveUrl, format, problem.Path); err == nil {
				section = url.String()
			}
		}
		problems.ReportFull(1, section, "", problem.Message, problem.Row, -1)
	}
}

func (self *Context) isVNFPackage() bool {
	return self.SOL004 || csar.IsSOL004(self.CSAR.Meta) || (self.CSAR.Signed != nil)
}

// Reports a TOSCA-Meta-File-Version that does not suit the TOSCA version of the entry definitions,
// which are read by the parsing context (see [csar.Meta.CheckVersion])
func (self *Context) checkMetaVersion(parsingContext *parsing.Context) {
	if self.CSAR.Meta == nil {
		return
	}
	if versionContext, version := grammars.DetectGrammarVersion(parsingContext); (version != nil) && (versionContext.Name == "tosca_definitions_version") {
		if err := self.CSAR.Meta.CheckVersion(*version, self.isVNFPackage()); err != nil {
			section := self.CSAR.URL.String()
			if url, _, err := csar.NewURL(self.CSAR.URL, self.CSAR.Format, csar.TOSCA_META_PATH); err == nil {
				section = url.String()
			}
			parsingContext.Problems.ReportFull(1, section, "", err.Error(), -1, -1)
		}
	}
}

type sol001VNFD interface {
	CheckSOL001VNFD(singleFlavour bool)
}

type packageArtifact interface {
	GetPackageArtifact(context contextpkg.Context) (exturl.URL, string, bool)
}

type packageArtifactURLs interface {
	GetPackageArtifactURLs() map[string]exturl.URL
}

// Returns the URLs of the artifacts (of node templates and types, and the files of operation
// implementations) that are not in the CSAR
func (self *Context) externalArtifacts(context contextpkg.Context) []string {
	var externalArtifacts []string
	add := func(url_ string) {
		if isExternal(url_) {
			externalArtifacts = append(externalArtifacts, url_)
		}
	}

	artifactNames := make(map[string]struct{})
	implementationUrls := make(map[string]exturl.URL)

	self.TraverseEntities(logPackage, nil, func(entityPtr parsing.EntityPtr) bool {
		if artifact, ok := entityPtr.(packageArtifact); ok {
			if named, ok := entityPtr.(parsing.Mappable); ok {
				artifactNames[named.GetKey()] = struct{}{}
			}
			if url, _, _ := artifact.GetPackageArtifact(context); url != nil {
				add(url.String())
			}
		}
		if implementation, ok := entityPtr.(packageArtifactURLs); ok {
			for implementation_, url := range implementation.GetPackageArtifactURLs() {
				implementationUrls[implementation_] = url
			}
		}
		return true
	})

	for implementation, url := range implementationUrls {
		// The implementation may be the name of an artifact (TOSCA 1.3 section 3.6.16), which is
		// already included above
		if _, ok := artifactNames[implementation]; !ok {
			add(url.String())
		}
	}
	sort.Strings(externalArtifacts)
	return externalArtifacts
}

// Returns the URLs of the imported files that are not in the CSAR
func (self *Context) externalImports() []string {
	self.filesLock.RLock()
	defer self.filesLock.RUnlock()

	var urls []string
	for _, file := range self.Files {
		if url := file.GetContext().URL; url != nil {
			if url_ := url.String(); isExternal(url_) {
				urls = append(urls, url_)
			}
		}
	}
	return urls
}

type packageArtifactFiles interface {
	GetArtifactFiles() (string, map[string]string)
}

func (self *Context) getSwImages(serviceTemplate *normal.ServiceTemplate) []csar.SwImage {
	prefix := self.csarPrefix()
	if prefix == "" {
		return nil
	}

	// Declared files of node template artifacts, for those that could not be resolved
	files := make(map[string]map[string]string)
	if (self.Root != nil) && (self.Root.EntityPtr != nil) {
		self.TraverseEntities(logPackage, nil, func(entityPtr parsing.EntityPtr) bool {
			if nodeTemplate, ok := entityPtr.(packageArtifactFiles); ok {
				name, artifactFiles := nodeTemplate.GetArtifactFiles()
				files[name] = artifactFiles
			}
			return true
		})
	}

	var swImages []csar.SwImage
	for nodeName, nodeTemplate := range serviceTemplate.NodeTemplates {
		for artifactName, artifact := range nodeTemplate.Artifacts {
			if _, ok := artifact.Types[SW_IMAGE_ARTIFACT_TYPE]; !ok {
				continue
			}
			var path string
			if strings.HasPrefix(artifact.SourcePath, prefix) {
				path = strings.TrimPrefix(artifact.SourcePath, prefix)
			} else if file := files[nodeName][artifactName]; (artifact.SourcePath == "") && (file != "") && !isExternal(file) {
				// The file could not be resolved relative to its document (already reported as a
				// problem), but its checksum can still be verified if found relative to the root of
				// the archive (as for SOL004 clause 5.4)
				path = file
			} else {
				continue
			}
			checksum, ok := artifact.Properties["checksum"].(*normal.Map)
			if !ok {
				continue
			}
			swImage := csar.SwImage{Name: nodeName + "." + artifactName, Path: path}
			for _, entry := range checksum.Entries {
				if primitive, ok := entry.(*normal.Primitive); ok {
					if key, ok := primitive.Key.(*normal.Primitive); ok {
						if value, ok := primitive.Primitive.(string); ok {
							switch key.Primitive {
							case "algorithm":
								swImage.Algorithm = value
							case "hash":
								swImage.Hash = value
							}
						}
					}
				}
			}
			swImages = append(swImages, swImage)
		}
	}
	sort.Slice(swImages, func(i, j int) bool { return swImages[i].Name < swImages[j].Name })
	return swImages
}

func (self *Context) csarPrefix() string {
	if url, _, err := csar.NewURL(self.CSAR.URL, self.CSAR.Format, ""); err == nil {
		return url.String()
	}
	return ""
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
