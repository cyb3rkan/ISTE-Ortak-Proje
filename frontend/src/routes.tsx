import { Outlet, Route, Routes } from "react-router";

import { AuthProvider } from "@/auth/AuthProvider";
import { ProtectedRoute } from "@/auth/ProtectedRoute";
import { AppShell } from "@/components/layout/AppShell";
import { AccountSettingsPage } from "@/pages/AccountSettingsPage";
import { MfaSettingsPage } from "@/pages/MfaSettingsPage";
import { AdminUsersPage } from "@/pages/AdminUsersPage";
import { AnalyzePage } from "@/pages/AnalyzePage";
import { ApiKeysPage } from "@/pages/ApiKeysPage";
import { BatchAnalyzePage } from "@/pages/BatchAnalyzePage";
import { CachePage } from "@/pages/CachePage";
import { DashboardPage } from "@/pages/DashboardPage";
import { ForgotPasswordPage } from "@/pages/ForgotPasswordPage";
import { LoginPage } from "@/pages/LoginPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { ProviderGuidePage } from "@/pages/ProviderGuidePage";
import { ProvidersPage } from "@/pages/ProvidersPage";
import { RegisterPage } from "@/pages/RegisterPage";
import { ReportPage } from "@/pages/ReportPage";
import { ResetPasswordPage } from "@/pages/ResetPasswordPage";
import { VerifyEmailPage } from "@/pages/VerifyEmailPage";

/**
 * Routing.
 *
 * `/login` and the account pages (`/register`, `/verify-email`,
 * `/forgot-password`, `/reset-password`) are always public and talk to the
 * real `/auth/*` API (docs/tr/security/accounts-api-contract.md). Every other
 * application route is wrapped in
 * `<ProtectedRoute>`, which is a no-op when `VITE_AUTH_MODE` is "disabled"
 * (local demo) and an auth gate when it is "jwt".
 *
 * Every real route (including `/login` and the 404 page) renders inside the
 * real-app layout route, which mounts `<AuthProvider>` (silent refresh in
 * "jwt" mode) and `<AppShell>` (sidebar, backend health badge).
 *
 * The former mock `/demo/*` prototype has been removed; `/demo` is an
 * ordinary unknown path (404).
 */
function RealAppLayout() {
  return (
    <AuthProvider>
      <AppShell>
        <Outlet />
      </AppShell>
    </AuthProvider>
  );
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<RealAppLayout />}>
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/verify-email" element={<VerifyEmailPage />} />
        <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        <Route path="/reset-password" element={<ResetPasswordPage />} />
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <DashboardPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/analyze"
          element={
            <ProtectedRoute>
              <AnalyzePage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/analyze/batch"
          element={
            <ProtectedRoute>
              <BatchAnalyzePage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/providers"
          element={
            <ProtectedRoute>
              <ProvidersPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/cache"
          element={
            <ProtectedRoute>
              <CachePage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/settings/api-keys"
          element={
            <ProtectedRoute>
              <ApiKeysPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/settings/api-keys/guides/:providerId"
          element={
            <ProtectedRoute>
              <ProviderGuidePage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/settings/account"
          element={
            <ProtectedRoute>
              <AccountSettingsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/settings/mfa"
          element={
            <ProtectedRoute>
              <MfaSettingsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/admin/users"
          element={
            <ProtectedRoute>
              <AdminUsersPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/reports/:reportId"
          element={
            <ProtectedRoute>
              <ReportPage />
            </ProtectedRoute>
          }
        />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
