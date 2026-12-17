package csar

import (
	contextpkg "context"
	"errors"
	"fmt"
	"strconv"

	"github.com/tliron/exturl"
)

func NewURL(csarUrl exturl.URL, format string, path string) (exturl.URL, exturl.URL, error) {
	if format == "" {
		format = csarUrl.Format()
	}

	if exturl.IsValidTarballArchiveFormat(format) {
		return exturl.NewTarballURL(path, csarUrl, format), exturl.NewTarballURL("", csarUrl, format), nil
	}

	switch format {
	case "zip", "csar":
		return exturl.NewZipURL(path, csarUrl), exturl.NewZipURL("", csarUrl), nil
	default:
		return nil, nil, fmt.Errorf("unsupported CSAR archive format: %q", format)
	}
}

func GetDefaultServiceTemplateURL(context contextpkg.Context, csarUrl exturl.URL, format string) (exturl.URL, exturl.URL, error) {
	return GetServiceTemplateURL(context, csarUrl, format, "")
}

func GetServiceTemplateURL(context contextpkg.Context, csarUrl exturl.URL, format string, serviceTemplateName string) (exturl.URL, exturl.URL, error) {
	url, repositoryUrl, metaProblems, err := GetServiceTemplateURLWithMetaProblems(context, csarUrl, format, serviceTemplateName)
	if len(metaProblems) > 0 {
		return nil, nil, errors.Join(append(metaProblems, err)...)
	}
	return url, repositoryUrl, err
}

// Like GetServiceTemplateURL, but continues with a TOSCA.meta that has problems, as long as the
// service template can still be located, returning the problems separately so that they can all
// be reported together with those of the service template
func GetServiceTemplateURLWithMetaProblems(context contextpkg.Context, csarUrl exturl.URL, format string, serviceTemplateName string) (exturl.URL, exturl.URL, []error, error) {
	url, repositoryUrl, _, metaProblems, err := GetServiceTemplateURLAndMeta(context, csarUrl, format, serviceTemplateName)
	return url, repositoryUrl, metaProblems, err
}

// Like GetServiceTemplateURLWithMetaProblems, but also returns the TOSCA.meta (which is nil if the
// archive does not have one)
func GetServiceTemplateURLAndMeta(context contextpkg.Context, csarUrl exturl.URL, format string, serviceTemplateName string) (exturl.URL, exturl.URL, *Meta, []error, error) {
	if format == "" {
		format = csarUrl.Format()
	}

	var metaProblems []error
	var readMeta *Meta
	meta, err := ReadMetaFromURL(context, csarUrl, format)
	if err != nil {
		if exturl.IsNotFound(err) {
			if meta, err = NewMetaFor(context, csarUrl, format); err != nil {
				return nil, nil, nil, nil, err
			}
		} else if meta != nil {
			if joined, ok := err.(interface{ Unwrap() []error }); ok {
				metaProblems = joined.Unwrap()
			} else {
				metaProblems = []error{err}
			}
			readMeta = meta
		} else {
			return nil, nil, nil, nil, err
		}
	} else {
		readMeta = meta
	}

	url, repositoryUrl, err := getServiceTemplateURL(context, csarUrl, format, serviceTemplateName, meta)
	if err != nil {
		return nil, nil, readMeta, metaProblems, err
	}
	return url, repositoryUrl, readMeta, metaProblems, nil
}

func getServiceTemplateURL(context contextpkg.Context, csarUrl exturl.URL, format string, serviceTemplateName string, meta *Meta) (exturl.URL, exturl.URL, error) {

	if (serviceTemplateName == "") || (serviceTemplateName == "0") {
		// Default entry point

		// Attempt to use Entry-Definitions in TOSCA.meta
		if meta.EntryDefinitions != "" {
			return NewURL(csarUrl, format, meta.EntryDefinitions)
		}

		// Attempt to find it in root of archive
		if path, err := GetRootPath(context, csarUrl, format); err == nil {
			return NewURL(csarUrl, format, path)
		} else {
			return nil, nil, err
		}
	} else {
		// Alternative entry points

		// Try as integer
		if serviceTemplateNumber, err := strconv.ParseUint(serviceTemplateName, 10, 64); err == nil {
			if otherDefinitionIndex := int(serviceTemplateNumber) - 1; (otherDefinitionIndex >= 0) && (otherDefinitionIndex < len(meta.OtherDefinitions)) {
				return NewURL(csarUrl, format, meta.OtherDefinitions[otherDefinitionIndex])
			}
		}

		// Try as string
		for _, otherDefinition := range meta.OtherDefinitions {
			if otherDefinition == serviceTemplateName {
				return NewURL(csarUrl, format, serviceTemplateName)
			}
		}
	}

	return nil, nil, fmt.Errorf("CSAR does not have service template %q: %s", serviceTemplateName, csarUrl.String())
}
