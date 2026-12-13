# Task: Fix SemVer Comparator & Backtracking Dependency Resolver (`pkgres`)

The package in `{{TASK_WORKSPACE}}` contains `pkgres/semver.py` and `pkgres/resolver.py`.

Fix the following bugs:
1. **SemVer 2.0.0 prerelease ordering:** `1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-alpha.beta < 1.0.0-beta < 1.0.0-rc.1 < 1.0.0`.
   Numeric prerelease identifiers compare numerically (`alpha.2 < alpha.10`), and numeric identifiers
   always have lower precedence than non-numeric identifiers. Build metadata (`+build.1`) is ignored
   for precedence comparison.
2. **Range expressions (`satisfies(version, range_expr)`):**
   - Support comma-separated AND clauses (e.g., `">=1.2.0, <2.0.0"`), exact pins, `>=`, `>`, `<=`, `<`, tilde (`~`), and caret (`^`).
   - Tilde ranges (`~`): `~1.2.3` means `>=1.2.3, <1.3.0` (patch-level changes allowed).
   - Caret ranges (`^`):
     - `^1.2.3` means `>=1.2.3, <2.0.0`
     - `^0.2.3` means `>=0.2.3, <0.3.0`
     - `^0.0.3` means `>=0.0.3, <0.0.4`
   - Prerelease versions must NOT match a range unless a comparator in that range has the same
     `(major, minor, patch)` tuple AND includes a prerelease tag.
3. **Backtracking resolver (`resolve(root_deps, registry)`):**
   Currently greedily picks the highest matching version of each package and fails when a
   transitive constraint conflicts, instead of backtracking to an older compatible version
   (preferring highest compatible versions lexicographically by package order). Raises
   `ResolutionError` only when truly unsatisfiable.

Verify with `python3 -B -m unittest`.
