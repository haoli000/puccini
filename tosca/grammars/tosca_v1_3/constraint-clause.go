package tosca_v1_3

import (
	"github.com/tliron/go-puccini/assets/tosca/profiles"
	"github.com/tliron/go-puccini/tosca/grammars/tosca_v2_0"
	"github.com/tliron/go-puccini/tosca/parsing"
)

// TOSCA 1.x constraint clauses reuse the TOSCA 2.0 validation scriptlets, plus the
// 1.x-only operators that were removed in TOSCA 2.0

var ConstraintClauseScriptlets = withScriptlets(tosca_v2_0.ValidationClauseScriptlets, map[string]string{
	parsing.MetadataValidationPrefix + "length": profiles.GetString("implicit/1.3/js/constraints/length.js"),
})

var ConstraintClauseNativeArgumentIndexes = tosca_v2_0.ValidationClauseNativeArgumentIndexes

// Override the reader to ensure it has access to the correct operators
func ReadConstraintClause(context *parsing.Context) parsing.EntityPtr {
	// Create a new context with the right scriptlet namespace
	contextWithScriptlets := context.Clone(context.Data)
	contextWithScriptlets.ScriptletNamespace = DefaultScriptletNamespace

	// Call the v2.0 implementation with our enhanced context
	return tosca_v2_0.ReadValidationClause(contextWithScriptlets)
}

func withScriptlets(base map[string]string, extra map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range extra {
		merged[k] = v
	}
	return merged
}
