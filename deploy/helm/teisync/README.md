# teisync Helm chart

teisync-server on Kubernetes: a Deployment with probes and a graceful drain, Services for the API and metrics, an
optional Ingress or Gateway API HTTPRoute, HorizontalPodAutoscaler, PodDisruptionBudget, ServiceMonitor and
NetworkPolicy. Postgres and Valkey are yours: the chart bundles neither, and creates no Secret.

```sh
kubectl create namespace teisync
kubectl -n teisync create secret generic teisync --from-env-file=teisync.env   # TEISYNC_DATABASE_URL, TEISYNC_BUS_URL, …
helm install teisync deploy/helm/teisync -n teisync -f my-values.yaml
helm test teisync -n teisync
```

[docs/kubernetes.md](../../../docs/kubernetes.md) walks through the values, exposing the server, scaling and
upgrades; every value is described in [values.yaml](values.yaml). Plain manifests rendered from this chart, for
clusters without Helm, are in [deploy/kubernetes](../../kubernetes).
