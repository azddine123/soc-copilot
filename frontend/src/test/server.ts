import { setupServer } from "msw/node";

/** Serveur MSW partagé : chaque test ajoute ses propres réponses avec `server.use(...)`. */
export const server = setupServer();
