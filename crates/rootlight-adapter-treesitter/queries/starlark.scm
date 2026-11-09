; Written Starlark syntax requires the dedicated complete native binder census.
; Calls and load labels retain gaps rather than Python import/callee authority.
(module) @root @module
(module) @signature @expression
(function_definition) @declaration @signature
(function_definition) @scope @expression
(function_definition name: (identifier) @definition)
(function_definition parameters: (parameters (identifier) @declaration @definition))
(function_definition parameters: (parameters
  (default_parameter name: (identifier) @definition) @declaration))
(assignment) @declaration
(assignment left: (identifier) @definition)
(identifier) @scope @reference
(identifier) @reference
(call) @expression
(comment) @comment
(string) @string
