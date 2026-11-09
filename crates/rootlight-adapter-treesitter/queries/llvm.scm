; Native LLVM module owners and exact global-name terminals only.
; Unsupported IR semantics remain a required file-level lowering gap.
(module) @root @module
(ERROR) @root
(module) @expression
(module (fn_define (function_header name: (global_var) @definition)) @declaration)
(module (declare (function_header name: (global_var) @definition)) @declaration)
(module (fn_define (function_header) @signature))
(module (declare (function_header) @signature))
(comment) @comment
