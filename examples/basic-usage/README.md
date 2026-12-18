# Basic usage

```bash
# one package, exact version
depverify verify lodash@4.17.21

# check what an AI assistant wrote against the real package
cat > generated.ts <<'TS'
import { z } from "zod";
import { notARealExport } from "zod";
TS
depverify verify zod@3.23.8 --code-file generated.ts

# a whole project (needs package.json; package-lock.json strongly recommended)
depverify scan --cwd ../sample-project --format json --output report.json
```

`../sample-project` is a tiny project (3 dependencies, lockfile v3) used by the smoke tests. Nothing is ever installed.
