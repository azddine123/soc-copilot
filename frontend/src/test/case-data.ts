/** Données réelles du cas DCSync (essai du 06/12/2026), servies par MSW dans les tests. */
import type { CaseDetail, EventPage, ReportDetail } from "../lib/api-types";
import caseJson from "./data/case-dcsync.json";
import eventsJson from "./data/events-selected.json";
import llmJson from "./data/report-llm.json";
import ragJson from "./data/report-rag.json";

const clone = <T>(value: unknown): T => structuredClone(value) as T;

export const CASE_ID = caseJson.id;
export const dcsyncCase = () => clone<CaseDetail>(caseJson);
export const reportLlm = () => clone<ReportDetail>(llmJson);
export const reportRag = () => clone<ReportDetail>(ragJson);
export const selectedEvents = () => clone<EventPage>(eventsJson);
