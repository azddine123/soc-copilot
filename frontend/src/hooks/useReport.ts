import { useQuery } from "@tanstack/react-query";
import { apiGet, type ApiError } from "../lib/api";
import type { ReportDetail } from "../lib/api-types";

/** Détail d'un rapport, partagé par la comparaison et le panneau du rapport. */
export function useReport(reportId: string) {
  return useQuery<ReportDetail, ApiError>({
    queryKey: ["report", reportId],
    queryFn: ({ signal }) => apiGet(`/api/reports/${reportId}`, signal),
  });
}
