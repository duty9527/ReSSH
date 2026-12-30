package skills

import _ "embed"

const (
	// RuleVersion tracks the canonical schema/content version of ressh/RULE.md
	// independently from the desktop application binary version.
	RuleVersion = "2.0.0"

	// SkillVersion tracks the canonical schema/content version of ressh/SKILL.md
	// independently from the desktop application binary version.
	SkillVersion = "2.0.0"
)

//go:embed ressh/RULE.md
var RuleMarkdown string

//go:embed ressh/SKILL.md
var SkillMarkdown string
