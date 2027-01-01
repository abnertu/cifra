# AGENTS Instructions

Cifra is a Secret Service provider in Rust. Its package `default` has no guard and can hold real passwords.

## Scope

- Build only the parts that the user named. A part is a command, an option, a package, a tool or a guide.
- Write each part that a review finding or your own idea asks for as a question to the user. Do not build it. A project otherwise grows beyond its purpose.

## Secrets

- Never read or print a real password, key, stored item, item label or attribute.
- Keep them out of Git, command arguments, logs and error messages.
- Use fake values in tests and fixtures.
- Never connect a build or a test to the session bus of the user. Start a private bus with a temporary `HOME`, `XDG_RUNTIME_DIR` and `XDG_DATA_HOME`.
- Never read a file below `~/.local/share/keyrings`.
- Keep the two guards in each build without the cargo feature `fixture` ([ADR 0008](docs/adr/0008-gates-for-real-secrets.md)). A promise alone does not keep a test away from real secrets.
  - `cifrad` and `cifra export` refuse the bus of a login session.
  - `cifra import` refuses the keyring files of a user.
- Give each key and each password the type `Guarded`, or a key type over it. No function gives their bytes out of the crate `crypto`, with one exception: `Guarded::send` writes a password to a Unix socket.
- Give each other secret the type `SecretBytes`. It has no `Display`, no `Clone` and a redacted `Debug`, so no format string can print it.

## Code

- Keep `unsafe` in the crate `crypto`. Each other crate forbids it.
- Use a primitive of a library. Never write a cipher, a mode or a key derivation. A fault there shows in no test. The one exception is the key derivation of the old keyring file ([ADR 0019](docs/adr/0019-open-the-old-keyring-file.md)).
- Declare a libsodium function only in `crates/crypto/src/sys.rs`, with its C prototype beside it. No compiler compares the two, so a reviewer must.
- Send each change of the keyring to the owner task. zbus runs calls as tasks, so two direct writes can interleave.
- Reach the data directory only through `Vfs`. A direct call is a write that no crash test sees. The one exception is `make_directory`: it runs before the directory exists, and touches no file of a store.
- Return a D-Bus error from a request. Never let a request panic.
- Request the bus name before you open a store file. Another provider can hold the name.
- Keep one blank line after a block and before a jump. rustfmt keeps blank lines and adds none, so review enforces this.

## License

- Read oo7 and gnome-keyring for behavior and file formats. Write the code new from the behavior.
- Copy code only with its license, its copyright line and an entry in [THIRD-PARTY.md](THIRD-PARTY.md).
- Name the source of each format fact in the document that states it.

## Git

- Write commits in [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) format.
- Start the type, the scope and the description in lowercase. Keep the case of code identifiers and proper nouns.
- For a non-trivial change, write a commit body that explains why.
- Mark a breaking change with `!` and a `BREAKING CHANGE:` footer.
- Author commits as the user alone. Add no agent trailers or links, such as `Co-Authored-By` or a session URL.
- Commit as the plan progresses.
- Before you push, squash related commits into one commit to keep the history clean.
- Push only after the user approves that push. A push is public and starts pipelines.

## Releases

- Version releases with [Semantic Versioning 2.0.0](https://semver.org/). `Cargo.toml` holds the only version literal.
- Name each release tag `vX.Y.Z`.
- Build `CHANGELOG.md` with git-cliff from the commit messages.
- Push `main` and the tag together, with `git push --atomic origin main vX.Y.Z`. No workflow starts on a tag.
- Publish no release before the user asks for it. The repository has no release workflow.

## Tests

- Add a test to the repo only when it guards behavior that no existing test covers.
- The test must fail when that behavior breaks. Weigh this before you add each test. A test that cannot fail hides the break that it claims to guard.
- Run throwaway tests freely to check your work.
- Keep throwaway tests out of the repo unless they meet the bar above.
- Test through the D-Bus interface, the command line or a public crate function.
- Test the known answers of libsodium inside the crate `crypto`. No public function takes the bytes of a key.
- See each new test fail before you write the code.

## Validation

- Load the `code-quality` skill before you change code.
- Prove a result on the program that the user runs, in its version. A test with another copy can pass while the program of the user fails.
- Run `just fmt`, then `just check`, after each change.
- Run `just docs` after you change a D-Bus interface, its comments or the options of the daemon. The clients read these comments as introspection data.
- Stage each new file before a Nix command. A flake sees tracked files only.
- Run a heavy Nix build in its own memory scope, such as `systemd-run --user --scope -p MemoryMax=10G`.

## CI

- Keep a CI check only when it catches a concrete failure that no existing check covers.
- Identify that failure before you add or keep the check.
- Apply the test rules to CI checks too.
- Run the repo's entry points against real inputs or isolated fixtures.
- Reject duplicate checks, source-text assertions, copied inventories and checks that only prove that a command or file exists. Such a check adds run time and catches no failure.
- Propagate command failures.
- Count a missing prerequisite or skipped required coverage as a failure. A skipped check otherwise reports success.
- After you change these rules, audit the repo against them.
- Validate changes locally. Then verify the required CI on the pushed commit. The CI environment differs from the local one.
- Set a time limit for each job, such as `timeout-minutes` or `timeout`. A hung job otherwise holds a runner until the host limit.
- Report each uncovered contract and each unavailable check.
- Name CI files in kebab-case by purpose, such as `deploy-production.yml`.
- Keep reserved host filenames, including `.gitlab-ci.yml`.
- Name workflows in Title Case, such as `Deploy Production`.
- Keep the repository name out of workflow names.
- Name the workflow that validates the whole repository by its action alone, such as `Validate`.
- Name job IDs in snake_case, such as `build_image`.
- Preserve proper nouns and code identifiers when applying case.
- Prefer a specific purpose, such as `deploy-production.yml`, over a vague name, such as `production.yml`.
- Omit redundant host or artifact words, as in `github-action-build.yml` and `build-workflow.yml`.
- Name each workflow, job and step by its target and action.
- Keep job display names unique within the repository. Required checks select a job by its name.
- Update dispatch references, dependencies, release gates, required check contexts and badges together when renaming CI artifacts.
- Protect the release tags. Only protected refs can read the release credentials.
- A tag pipeline uses the CI config of the tagged commit. Merge a CI change to the default branch before you tag.
- Run the checks in a workflow on `pull_request` and on `push` to `main`.
- In a workflow with a `paths` filter, include each local action and each reusable workflow that the workflow uses. A change to one of them then starts the workflow.
- Start each GitHub step name with a verb, such as `Install Dependencies` or `Run Tests`.
- Check out release jobs with `fetch-depth: 0`, so that the ancestry check sees the default branch.
- Keep release secrets in an environment that allows only the release tags. Protect the tags with a tag ruleset.

## Docs

- Keep each doc concise and plain. Each sentence must carry information.
- Write only general rules in `AGENTS.md`. A general rule changes how an agent does later, unrelated tasks.
- Record a fact about one place or one failure at its source: a code comment, a test, a commit body, an ADR or an issue.
- Generate a reference for options, commands and an API from the code. Write Markdown by hand only for content that no declaration holds. A hand-copied table goes stale.
- Give the reason of a rule in the same list item, when an agent cannot derive it. The reason decides the cases that the rule does not name.
- Start a section of rules with a lead paragraph only when its rules share one reason or one principle. State it in one to three descriptions.
- Write no instruction in a lead. Write each rule as a list item, one rule for each item.
- A lead must decide a case that no item names. Delete a lead for which you can name no such case.
- State only what a reader can check in the code, a test, a measurement or a source. Describe a planned feature as planned.
- Leave out praise words, such as `powerful` or `seamless`. Use `all`, `each` and `never` in a claim only when the code enforces it.
- Use the word that a developer with English as a second language knows. Explain a term of the project once, at its first use.
- Write English docs in US English. Follow these rules of [ASD-STE100](https://www.asd-ste100.org/), but not its dictionary:
  - Give one instruction in each sentence.
  - Write instructions in the imperative and in the active voice.
  - Use one word for one meaning, and one meaning for one word.
  - An instruction has 20 words or fewer. A description has 25 words or fewer.
- Review each sentence over these limits. Split it if it holds more than one instruction or fact.
- Use a numbered list for three or more instructions in a fixed order, also across sentences.
- Write a set of full-sentence items, or of more than five items, as a bullet list. Otherwise, the set can stay in one sentence, even when the sentence is over the limits.
- Write a non-English doc in two passes:
  1. Write an English draft to these rules.
  2. Translate the draft:
     1. Keep its sentence boundaries and one term for each concept.
     2. Keep commands, paths and code unchanged.
     3. Use the natural word order of the target language.
- Read [docs/threat-model.md](docs/threat-model.md) before you change what the daemon stores, sends or logs.
- Read [docs/format.md](docs/format.md) before you change a byte that the store writes. A changed layout gets a new version.
- Read [docs/durability.md](docs/durability.md) before you change how the store writes, or what a stopped collection answers.
- Read the record in [docs/adr/](docs/adr/) before you change a decision that it holds. Write a new record for a new decision.
- Read [docs/development.md](docs/development.md) before you add a tool or a check.
- Keep the README honest: the code has no independent audit.
