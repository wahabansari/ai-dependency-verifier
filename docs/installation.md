# Installation

Requires Node.js 22.22.2+, 24.15+ or 26+.

## From source

```bash
git clone <repository-url>
cd ai-dependency-verifier
npm ci --ignore-scripts
npm run build
npm link        # creates the global `depverify` command
depverify --help
```

`npm link` was verified manually on Windows (with an isolated global prefix; it is not part of the automated smoke suite). Remove with `npm unlink -g ai-dependency-verifier`.

## From npm (after publication)

```bash
npm install -g ai-dependency-verifier
npx --yes ai-dependency-verifier scan
```

The published name must be confirmed first (`npm view <name>`); at the time of writing `ai-dependency-verifier` and `depverify` were unclaimed.

## Inside a project

```bash
npm install -D ai-dependency-verifier
npx depverify scan
```

Add `"verify-deps": "depverify scan"` to your scripts to run it in CI. Always use `--ignore-scripts` when installing tools you have not reviewed.
