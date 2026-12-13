# Task: Fix Path Parameter Matching in `minirouter`

In `{{TASK_WORKSPACE}}`, fix `minirouter/router.py` so `Router.match(path)` properly:
1. Matches static segments exactly and `:param` segments (capturing their values in a dict).
2. Prefers exact static routes over parameterized routes when both match the same path
   (e.g., `/users/me` must match static `/users/me` over `/users/:id` regardless of registration order).
3. Normalizes trailing slashes (`/users/42/` matches `/users/:id`).
4. Returns `None` if no route matches.

Verify with `python3 -B -m unittest`.
