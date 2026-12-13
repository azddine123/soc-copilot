import type { RouteObject } from "react-router";
import CalibrationPage from "../pages/CalibrationPage";
import CasePage from "../pages/CasePage";
import EvaluationPage from "../pages/EvaluationPage";
import HistoryPage from "../pages/HistoryPage";
import NewCasePage from "../pages/NewCasePage";
import StatusPage from "../pages/StatusPage";
import { Layout, NotFound } from "./Layout";

/** Routes de l'application (plan 5c, « Pages et routes du frontend »). */
export const routes: RouteObject[] = [
  {
    element: <Layout />,
    children: [
      { path: "/", element: <HistoryPage /> },
      { path: "/nouveau", element: <NewCasePage /> },
      { path: "/cas/:id", element: <CasePage /> },
      { path: "/etat", element: <StatusPage /> },
      { path: "/evaluation", element: <EvaluationPage /> },
      { path: "/evaluation/calibration", element: <CalibrationPage /> },
      { path: "*", element: <NotFound /> },
    ],
  },
];
