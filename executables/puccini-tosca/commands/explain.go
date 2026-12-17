package commands

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	problemspkg "github.com/tliron/go-kutil/problems"
	"github.com/tliron/go-kutil/terminal"
	"github.com/tliron/go-kutil/util"
	"github.com/tliron/go-puccini/tosca/explain"
)

var explainProblems bool

func init() {
	rootCommand.AddCommand(explainCommand)
}

var explainCommand = &cobra.Command{
	Use:   "explain [[RULE ID]]",
	Short: "Explain the rules of reported problems",
	Long:  `Lists the rules that problems are identified with (see "--explain"), or describes one of them.`,
	Args:  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		var rules []*explain.Rule
		if len(args) == 1 {
			rule := explain.Get(args[0])
			if rule == nil {
				util.Failf("unknown rule: %s", args[0])
			}
			rules = []*explain.Rule{rule}
		} else {
			rules = explain.Rules
		}

		if format != "" {
			util.FailOnError(Transcriber().Write(rules))
		} else if !terminal.Quiet {
			stylist := terminal.StdoutStylist
			width := 0
			for _, rule := range rules {
				width = max(width, len(rule.ID))
			}
			for index, rule := range rules {
				if len(args) == 0 {
					fmt.Fprintf(os.Stdout, "%s%s  %s\n", stylist.Name(rule.ID), strings.Repeat(" ", width-len(rule.ID)), rule.Title)
				} else {
					if index > 0 {
						fmt.Fprintln(os.Stdout)
					}
					writeRule(os.Stdout, stylist, rule, 0, 0)
				}
			}
		}
	},
}

func addExplainFlag(command *cobra.Command) {
	command.Flags().BoolVarP(&explainProblems, "explain", "E", false, "identify the rule of each problem and describe the rules")
}

type explainedProblem struct {
	Section string `json:"section" yaml:"section"`
	Item    string `json:"item" yaml:"item"`
	Message string `json:"message" yaml:"message"`
	Row     int    `json:"row" yaml:"row"`
	Column  int    `json:"column" yaml:"column"`
	Rule    string `json:"rule,omitempty" yaml:"rule,omitempty"`
}

type explainedProblems struct {
	Problems []explainedProblem `json:"problems" yaml:"problems"`
	Rules    []*explain.Rule    `json:"rules" yaml:"rules"`
}

// Problems sorted as when printed, with their rules (nil if unknown), and the matched rules in catalog order
func explainedProblemSlice(problems *problemspkg.Problems) (problemspkg.ProblemSlice, []*explain.Rule, []*explain.Rule, map[*explain.Rule]int) {
	slice := problems.Slice()
	sort.Sort(slice)
	problemRules := make([]*explain.Rule, len(slice))
	var rules []*explain.Rule
	counts := make(map[*explain.Rule]int)
	for index, problem := range slice {
		rule := explain.Match(problem.Message)
		problemRules[index] = rule
		if rule != nil {
			if counts[rule] == 0 {
				rules = append(rules, rule)
			}
			counts[rule]++
		}
	}
	order := make(map[*explain.Rule]int)
	for index, rule := range explain.Rules {
		order[rule] = index
	}
	sort.SliceStable(rules, func(i, j int) bool {
		return order[rules[i]] < order[rules[j]]
	})
	return slice, problemRules, rules, counts
}

func toExplainedProblems(problems *problemspkg.Problems) explainedProblems {
	slice, problemRules, rules, _ := explainedProblemSlice(problems)
	result := explainedProblems{Rules: rules}
	for index, problem := range slice {
		explained := explainedProblem{
			Section: problem.Section,
			Item:    problem.Item,
			Message: problem.Message,
			Row:     problem.Row,
			Column:  problem.Column,
		}
		if rule := problemRules[index]; rule != nil {
			explained.Rule = rule.ID
		}
		result.Problems = append(result.Problems, explained)
	}
	return result
}

// Like [problemspkg.Problems.Write], with the rule of each problem and a description of the rules
func writeExplainedProblems(writer io.Writer, stylist *terminal.Stylist, problems *problemspkg.Problems, locate bool) {
	slice, problemRules, rules, counts := explainedProblemSlice(problems)

	fmt.Fprintf(writer, "%s (%d)\n", stylist.Heading("Problems"), len(slice))
	var currentSection string
	for index, problem := range slice {
		if problem.Section != currentSection {
			currentSection = problem.Section
			fmt.Fprint(writer, terminal.IndentString(1))
			if currentSection != "" {
				fmt.Fprintf(writer, "%s\n", stylist.Value(currentSection))
			} else {
				fmt.Fprintln(writer, "General")
			}
		}

		fmt.Fprint(writer, terminal.IndentString(2))
		if rule := problemRules[index]; rule != nil {
			fmt.Fprintf(writer, "%s [%s]\n", problem, stylist.Name(rule.ID))
		} else {
			fmt.Fprintf(writer, "%s\n", problem)
		}

		if locate && (len(problem.Callers) > 0) {
			for index, caller := range problem.Callers {
				fmt.Fprint(writer, terminal.IndentString(2))
				if index == 0 {
					fmt.Fprintf(writer, "└─%s()\n", caller.Function)
				} else {
					fmt.Fprintf(writer, "  %s()\n", caller.Function)
				}
				fmt.Fprint(writer, terminal.IndentString(2))
				fmt.Fprint(writer, "  ")
				fmt.Fprint(writer, terminal.IndentString(1))
				fmt.Fprintf(writer, "%s:%d\n", caller.File, caller.Line)
			}
		}
	}

	if len(rules) > 0 {
		fmt.Fprintf(writer, "\n%s (%d)\n", stylist.Heading("Rules"), len(rules))
		for index, rule := range rules {
			if index > 0 {
				fmt.Fprintln(writer)
			}
			writeRule(writer, stylist, rule, counts[rule], 1)
		}
	}
}

func writeRule(writer io.Writer, stylist *terminal.Stylist, rule *explain.Rule, count int, indent int) {
	fmt.Fprint(writer, terminal.IndentString(indent))
	if count > 0 {
		fmt.Fprintf(writer, "%s (%d): %s\n", stylist.Name(rule.ID), count, rule.Title)
	} else {
		fmt.Fprintf(writer, "%s: %s\n", stylist.Name(rule.ID), rule.Title)
	}
	for _, line := range [][2]string{{"Spec", rule.Spec}, {"Rule", rule.Description}, {"Fix", rule.Fix}} {
		fmt.Fprint(writer, terminal.IndentString(indent+1))
		fmt.Fprintf(writer, "%s: %s\n", line[0], wrap(line[1], len(line[0])+2+(indent+1)*2))
	}
}

// Wraps at 100 columns, indenting continuation lines
func wrap(text string, indent int) string {
	var builder strings.Builder
	column := indent
	for index, word := range strings.Fields(text) {
		if index > 0 {
			if column+1+len(word) > 100 {
				builder.WriteString("\n")
				builder.WriteString(strings.Repeat(" ", indent))
				column = indent
			} else {
				builder.WriteString(" ")
				column++
			}
		}
		builder.WriteString(word)
		column += len(word)
	}
	return builder.String()
}
