# Threat intelligence snapshots

The bundled snapshots were fetched on the UTC date in
[`snapshots/metadata.json`](snapshots/metadata.json). The CISA KEV snapshot
contains the CVE identifiers and catalog version. The FireHOL level 1 snapshot
retains the publisher's source metadata and CIDR list. `enrich --refresh-intel`
downloads both feeds into the ignored cache. Audited provenance records the
fetch date and whether enrichment used a download, cached copy, or snapshot.
