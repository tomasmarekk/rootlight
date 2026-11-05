; Explicit lambda headers and application brackets have distinct native owners.
; Formal references also enter identity extraction with their complete context.
(program) @root @module @signature
(ERROR) @root @signature
(func_app
  parameter1: (variable)
  function: (assignment_func)
  parameter2: (func_definition)) @scope @declaration @definition
; The native query engine retains at most three captures per node per pattern.
(func_app
  parameter1: (variable)
  function: (assignment_func)
  parameter2: (func_definition)) @signature
(parameter_pass (variable) @declaration @definition @signature)
(parameter_pass) @signature
(func_definition) @signature
(variable) @reference @signature
[(func_app) (sql_expression) (system_command) (dsl) (invalid_atom)] @expression
[(comment) (comment_block)] @comment
[(string) (char)] @string
