# Deployment configuration

- Treat everything under `deploy/`, including environment overlays and image
  overrides, as public. Commit only values approved for publication.
- Use the chart's existing `forceLoadSecrets` setting to load the application
  Secret for credentials, tokens, and private keys. Use the existing
  `configMapKeyRef` pattern for non-secret configuration that is managed outside
  this repository.
- Reuse the reference names already present in the target environment. If you
  need a new Secret, ConfigMap, or key, coordinate with the deployment owner and
  verify it exists before rolling out a workload that requires it.
- Render the affected values with the chart version used by the target
  deployment. In the PR, list the environments changed, any new required
  references, and the companion change or rollout dependency.
