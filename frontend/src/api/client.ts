export { setRequestLocale } from "./requestLocale";
export { ApiError, setAuthRefreshHandler, setAuthToken, type ListParams } from "./http";
export type * from "./types";
import { systemApi } from "./domains/system";
import { auditApi } from "./domains/audit";
import { profilesApi } from "./domains/profiles";
import { hostsApi } from "./domains/hosts";
import { reportsApi } from "./domains/reports";
import { authApi } from "./domains/auth";
import { playbooksApi } from "./domains/playbooks";
import { jobsApi } from "./domains/jobs";
import { remediationsApi } from "./domains/remediations";
import { aagApi } from "./domains/aag";

export const api = {
  ...systemApi,
  ...auditApi,
  ...profilesApi,
  ...hostsApi,
  ...reportsApi,
  ...authApi,
  ...playbooksApi,
  ...jobsApi,
  ...remediationsApi,
  ...aagApi,
};
