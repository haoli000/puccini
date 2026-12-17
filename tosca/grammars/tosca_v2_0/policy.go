package tosca_v2_0

import (
	"github.com/tliron/go-puccini/normal"
	"github.com/tliron/go-puccini/tosca/parsing"
)

//
// Policy
//
// [TOSCA-v2.0] @ ?
// [TOSCA-Simple-Profile-YAML-v1.3] @ 3.8.6
// [TOSCA-Simple-Profile-YAML-v1.2] @ 3.8.6
// [TOSCA-Simple-Profile-YAML-v1.1] @ 3.7.6
// [TOSCA-Simple-Profile-YAML-v1.0] @ 3.7.6
//

type Policy struct {
	*Entity `name:"policy"`
	Name    string `namespace:""`

	PolicyTypeName                 *string            `read:"type" mandatory:""`
	Metadata                       Metadata           `read:"metadata,Metadata"` // introduced in TOSCA 1.1
	Description                    *string            `read:"description"`
	Properties                     Values             `read:"properties,Value"`
	TargetNodeTemplateOrGroupNames *[]string          `read:"targets"`
	TriggerDefinitions             TriggerDefinitions `read:"triggers,TriggerDefinition" inherit:"triggers,PolicyType"` // introduced in TOSCA 1.1

	PolicyType          *PolicyType   `lookup:"type,PolicyTypeName" traverse:"ignore" json:"-" yaml:"-"`
	TargetNodeTemplates NodeTemplates `lookup:"targets,TargetNodeTemplateOrGroupNames" traverse:"ignore" json:"-" yaml:"-"`
	TargetGroups        Groups        `lookup:"targets,TargetNodeTemplateOrGroupNames" traverse:"ignore" json:"-" yaml:"-"`
}

func NewPolicy(context *parsing.Context) *Policy {
	return &Policy{
		Entity:             NewEntity(context),
		Name:               context.Name,
		Properties:         make(Values),
		TriggerDefinitions: make(TriggerDefinitions),
	}
}

// ([parsing.Reader] signature)
func ReadPolicy(context *parsing.Context) parsing.EntityPtr {
	self := NewPolicy(context)
	context.ValidateUnsupportedFields(context.ReadFields(self))
	return self
}

// ([parsing.Mappable] interface)
func (self *Policy) GetKey() string {
	return self.Name
}

// ([parsing.Renderable] interface)
func (self *Policy) Render() {
	// Avoid rendering more than once
	self.renderOnce.Do(self.render)
}

func (self *Policy) render() {
	logRender.Debugf("policy: %s", self.Name)

	if self.PolicyType == nil {
		return
	}

	self.Properties.RenderProperties(self.PolicyType.PropertyDefinitions, self.Context.FieldChild("properties", nil))

	// Validate targets

	if len(self.PolicyType.TargetNodeTypes) > 0 {
		for index, nodeTemplate := range self.TargetNodeTemplates {
			compatible := false
			for _, nodeType := range self.PolicyType.TargetNodeTypes {
				if self.Context.Hierarchy.IsCompatible(nodeType, nodeTemplate.NodeType) {
					compatible = true
					break
				}
			}

			if !compatible {
				childContext := self.Context.FieldChild("targets", nil).ListChild(index, nil)
				childContext.ReportIncompatible(nodeTemplate.Name, "policy", "target")
			}
		}
	}

	if len(self.PolicyType.TargetGroupTypes) > 0 {
		for index, group := range self.TargetGroups {
			compatible := false
			for _, groupType := range self.PolicyType.TargetGroupTypes {
				if self.Context.Hierarchy.IsCompatible(groupType, group.GroupType) {
					compatible = true
					break
				}
			}

			if !compatible {
				childContext := self.Context.FieldChild("targets", nil).ListChild(index, nil)
				childContext.ReportIncompatible(group.Name, "policy", "target")
			}
		}
	}
}

// Validates that "call_operation" activities in the policy's triggers refer to an existing
// interface operation of the policy's targets. A policy without targets applies to the
// topology, in which case at least one node template must have the operation.
// [TOSCA-Simple-Profile-YAML-v1.3] @ 3.6.23.3, 3.8.6
func (self *Policy) ValidateTriggerCallOperations(topologyNodeTemplates NodeTemplates) {
	targeted := (self.TargetNodeTemplateOrGroupNames != nil) && (len(*self.TargetNodeTemplateOrGroupNames) > 0)

	var nodeTemplates NodeTemplates
	if targeted {
		nodeTemplates = append(nodeTemplates, self.TargetNodeTemplates...)
		for _, group := range self.TargetGroups {
			nodeTemplates = append(nodeTemplates, group.MemberNodeTemplates...)
		}
	} else {
		nodeTemplates = topologyNodeTemplates
	}

	for _, triggerDefinition := range self.TriggerDefinitions {
		for _, activity := range triggerDefinition.Action {
			if (activity == nil) || (activity.CallOperation == nil) || (activity.CallOperation.InterfaceAndOperation == nil) {
				continue
			}

			callOperation := activity.CallOperation
			context := callOperation.Context.FieldChild("operation", *callOperation.InterfaceAndOperation)

			if _, _, ok := SplitInterfaceAndOperation(*callOperation.InterfaceAndOperation); !ok {
				context.ReportValueWrongFormat("interface.operation")
				continue
			}

			found := false
			for _, nodeTemplate := range nodeTemplates {
				if nodeTemplate.HasOperation(*callOperation.InterfaceAndOperation) {
					found = true
				} else if targeted {
					context.ReportReferenceNotFound("operation", nodeTemplate)
				}
			}

			if !targeted && !found {
				context.ReportReferenceNotFound("operation", self)
			}
		}
	}
}

// Validates that a trigger "event" names an interface notification on the identified resource:
// the policy's targets (group targets include their members), or the topology when there are no
// targets or a "target_filter" locates the resource. TOSCA 1.3 does not define how the event refers
// to the notification, so the bare notification name, "<interface_name>.<notification_name>" and
// "<interface_type_name>.<notification_name>" (as used by ETSI SOL001) are all accepted.
// [TOSCA-Simple-Profile-YAML-v1.3] @ 3.6.22.2
func (self *Policy) ValidateTriggerEvents(topologyNodeTemplates NodeTemplates) {
	targeted := (self.TargetNodeTemplateOrGroupNames != nil) && (len(*self.TargetNodeTemplateOrGroupNames) > 0)

	for _, triggerDefinition := range self.TriggerDefinitions {
		if (triggerDefinition == nil) || !triggerDefinition.EventIsNotification || (triggerDefinition.Event == nil) {
			continue
		}

		event := *triggerDefinition.Event
		found := false

		if targeted && !triggerDefinition.HasTargetFilter {
			for _, nodeTemplate := range self.TargetNodeTemplates {
				if nodeTemplate.HasNotification(event) {
					found = true
				}
			}
			for _, group := range self.TargetGroups {
				if group.HasNotification(event) {
					found = true
				}
				for _, nodeTemplate := range group.MemberNodeTemplates {
					if nodeTemplate.HasNotification(event) {
						found = true
					}
				}
			}
		} else {
			for _, nodeTemplate := range topologyNodeTemplates {
				if nodeTemplate.HasNotification(event) {
					found = true
				}
			}
		}

		if !found {
			triggerDefinition.Context.FieldChild("event", event).ReportReferenceNotFound("notification", self)
		}
	}
}

func (self *Policy) Normalize(normalServiceTemplate *normal.ServiceTemplate) *normal.Policy {
	logNormalize.Debugf("policy: %s", self.Name)

	normalPolicy := normalServiceTemplate.NewPolicy(self.Name)

	normalPolicy.Metadata = self.Metadata

	if self.Description != nil {
		normalPolicy.Description = *self.Description
	}

	if types, ok := normal.GetEntityTypes(self.Context.Hierarchy, self.PolicyType); ok {
		normalPolicy.Types = types
	}

	self.Properties.Normalize(normalPolicy.Properties)

	for _, nodeTemplate := range self.TargetNodeTemplates {
		if normalNodeTemplate, ok := normalServiceTemplate.NodeTemplates[nodeTemplate.Name]; ok {
			normalPolicy.NodeTemplateTargets = append(normalPolicy.NodeTemplateTargets, normalNodeTemplate)
		}
	}

	for _, group := range self.TargetGroups {
		if normalGroup, ok := normalServiceTemplate.Groups[group.Name]; ok {
			normalPolicy.GroupTargets = append(normalPolicy.GroupTargets, normalGroup)
		}
	}

	self.TriggerDefinitions.Normalize(normalPolicy)

	return normalPolicy
}

//
// Policies
//

type Policies []*Policy

func (self Policies) Normalize(normalServiceTemplate *normal.ServiceTemplate) {
	for _, policy := range self {
		normalServiceTemplate.Policies[policy.Name] = policy.Normalize(normalServiceTemplate)
	}
}
