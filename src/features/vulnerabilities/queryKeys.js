export const vulnerabilityKeys = {
  initial: ["vulnerability-dashboard-initial"],
  details: ["vulnerability-dashboard-details"],
  summary: (filters, revision) => [
    "vulnerability-dashboard",
    filters,
    revision,
  ],
  trends: (days) => ["vulnerability-trends", days],
  trending: (context) => ["trending-vulnerability-passports", context],
  assets: ["vulnerability-asset-filter-options"],
  list: (...params) => ["vulnerabilities", ...params],
  hosts: (...params) => ["vulnerability-hosts", ...params],
  resolution: (...params) => ["remediation-resolution-stats", ...params],
};

export function invalidateRemediation(client) {
  return Promise.all(
    [vulnerabilityKeys.hosts(), vulnerabilityKeys.resolution()].map(
      (queryKey) => client.invalidateQueries({ queryKey }),
    ),
  );
}
