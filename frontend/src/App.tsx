import { AppRoutes } from "@/routes";

/**
 * Providers are mounted in `routes.tsx`: the app layout route owns
 * `AuthProvider` + `AppShell`.
 */
export function App() {
  return <AppRoutes />;
}
