# Expected behaviour of samples/. Usage: jq -r --argjson sandbox true|false -f ci/assert.jq out.json
.submissions as $s
| (.pairs[] | select(.a == "alice" and .b == "bob")) as $ab
| {
    libclang: (.libclang == "ok"),
    judy_R01: ($s.judy.rules.R01.status == "違規" and $s.judy.rules.R01.count == 7),
    dave_R01_R02: ($s.dave.rules.R01.status == "違規" and $s.dave.rules.R02.status == "違規"),
    erin_R03_R07: ($s.erin.rules.R03.status == "違規" and $s.erin.rules.R07.status == "違規"),
    henry_R08: ($s.henry.rules.R08.status == "違規"),
    erin_lint: ($s.erin.lint["performance-avoid-endl"] == 2),
    alice_bob_flagged: ($ab.verdict != "正常"),
    no_error_violations: ([$s.alice, $s.bob, $s.carol, $s.frank, $s.grace | .error_violations == 0] | all)
  }
+ (if $sandbox then {
    privdrop: (.sandbox.privdrop and .sandbox.namespaces and .sandbox.pid_ns),
    henry_R09: ($s.henry.rules.R09.status == "違規"),
    henry_blocked: ($s.henry.blocked > 0),
    callgrind: ([$s[] | select(.lang != "python") | .callgrind.ok == true] | all)
  } else {} end)
| [to_entries[] | select(.value | not) | .key] as $failed
| if $failed == [] then "斷言全部通過：\(keys_unsorted | join(", "))" else error("斷言失敗：\($failed | join(", "))") end
