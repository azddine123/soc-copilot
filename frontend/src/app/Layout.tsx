import { Link, NavLink, Outlet } from "react-router";
import { ArgosLogo } from "../components/ui/ArgosLogo";
import { btn } from "../components/ui/styles";

const navClass = ({ isActive }: { isActive: boolean }) =>
  `border-b-2 py-2 no-underline ${
    isActive ? "border-signal font-medium text-ink" : "border-transparent text-muted hover:text-ink"
  }`;

/** Coquille commune : en-tête Argos, navigation, contenu de la page. */
export function Layout() {
  return (
    <div className="min-h-screen">
      <header className="flex flex-wrap items-center gap-7 border-b border-line bg-surface px-6 py-4 md:px-10">
        <Link to="/" className="flex items-center gap-2.5 text-ink no-underline">
          <ArgosLogo />
          <span className="font-display text-[22px] font-semibold">Argos</span>
        </Link>
        <nav aria-label="Navigation principale" className="flex flex-wrap gap-5">
          <NavLink to="/" end className={navClass}>
            Investigations
          </NavLink>
          <NavLink to="/evaluation" className={navClass}>
            Évaluation
          </NavLink>
          <NavLink to="/etat" className={navClass}>
            État du socle
          </NavLink>
        </nav>
        <div className="grow" />
        <Link to="/nouveau" className={`${btn.primary} no-underline`}>
          Nouvelle investigation
        </Link>
      </header>
      <Outlet />
    </div>
  );
}

/** Page affichée pour une adresse inconnue. */
export function NotFound() {
  return (
    <main className="mx-auto max-w-[1200px] px-6 py-10 md:px-10">
      <h1 className="m-0 text-3xl">Page introuvable</h1>
      <p className="text-muted">
        Cette adresse ne correspond à aucune page. <Link to="/">Revenir aux investigations</Link>.
      </p>
    </main>
  );
}
