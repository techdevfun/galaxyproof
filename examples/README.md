# Examples

A small clean tree to run galaxyproof against:

- `ansible_collections/acme/web` - a collection with a real
  MANIFEST.json / FILES.json hash chain.
- `roles/webserver` - a role, locked by tree hash.
- `requirements.yml` - exact pins for both.
- `galaxyproof.lock.json` - the lock for this tree, as committed.

From the repository root, after `npm run build`:

```bash
node dist/cli.js inventory --root examples --requirements examples/requirements.yml
node dist/cli.js check --root examples --lock examples/galaxyproof.lock.json --requirements examples/requirements.yml
```

Try breaking it: add a file under the collection, edit a task, or
change a pin in `requirements.yml` to `>=1.0.0`, then run check again
and watch the verdict move.
