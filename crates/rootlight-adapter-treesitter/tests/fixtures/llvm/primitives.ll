; Physical source marker λ😀; SSA operands never donate named function owners.
declare i32 @"external name"(ptr)
define i32 @entry(ptr %input) {
entry:
  %result = call i32 @"external name"(ptr %input)
  ret i32 %result
}
