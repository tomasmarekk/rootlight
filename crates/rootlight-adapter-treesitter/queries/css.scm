; CSS declarations retain raw selectors and escaped identifiers as source evidence.
; Value functions are not programming-language calls; cascade resolution is separate.
(stylesheet) @root @module @scope
(rule_set (selectors) @definition) @declaration @scope
(keyframes_statement (keyframes_name) @definition) @declaration @scope
((at_rule (at_keyword) @definition (block)) @declaration
 (#match? @definition "(?i)^@font-face$"))
(declaration (property_name) @definition) @declaration
(import_statement) @import
[(media_statement) (supports_statement) (scope_statement)
 (keyframe_block)] @scope @scope_type
((at_rule (block)) @scope @scope_type
 (#not-match? @scope_type "(?i)^@font-face(\\s|[{/]|$)"))
(block) @scope
(keyframe_block_list) @scope
(comment) @comment @documentation
(js_comment) @comment
(string_value) @string
