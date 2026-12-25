// Hands configurations from the documentation to the check of the program that each is for, for `test_spv_operating.py`.
// Prints a list with null for each that the program takes, and with its complaint for another one.
import { load } from "./light_questions.mjs"

const found = []
for (const [program, parse, config] of JSON.parse(process.argv[2])) {
  const { [parse]: check } = await load(program)
  try {
    check(JSON.stringify(config))
    found.push(null)
  } catch (error) {
    found.push(error.message)
  }
}
console.log(JSON.stringify(found))
