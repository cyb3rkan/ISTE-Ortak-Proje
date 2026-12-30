import { Navigate, Outlet, Route, Routes } from "react-router";

import { AuthProvider } from "@/auth/AuthProvider";
import { ProtectedRoute } from "@/auth/ProtectedRoute";
import { AppShell } from "@/components/layout/AppShell";
import { AdminRoute, StoredAccountRoute, UserRoute } from "@/components/layout/RoleRoute";
import { AccountSettingsPage } from "@/pages/AccountSettingsPage";
import { MfaSettingsPage } from "@/pages/MfaSettingsPage";
import { AnalyzePage } from "@/pages/AnalyzePage";
import { AnnouncementsPage } from "@/pages/AnnouncementsPage";
import { ApiKeysPage } from "@/pages/ApiKeysPage";
import { BatchAnalyzePage } from "@/pages/BatchAnalyzePage";
import { CachePage } from "@/pages/CachePage";
import { ForgotPasswordPage } from "@/pages/ForgotPasswordPage";
import { HomePage } from "@/pages/HomePage";
import { LoginPage } from "@/pages/LoginPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { ProviderGuidePage } from "@/pages/ProviderGuidePage";
import { ProvidersPage } from "@/pages/ProvidersPage";
import { RegisterPage } from "@/pages/RegisterPage";
import { ReportPage } from "@/pages/ReportPage";
import { ResetPasswordPage } from "@/pages/ResetPasswordPage";
import { VerifyEmailPage } from "@/pages/VerifyEmailPage";
import { AccountsPage } from "@/pages/admin/AccountsPage";
import { AuditPage } from "@/pages/admin/AuditPage";
import { UsersPage } from "@/pages/admin/UsersPage";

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
 * Pages by role (components/layout/RoleRoute.tsx): `UserRoute` pages send both
 * administrator levels to their home page, `AdminRoute only=…` pages belong to
 * one level. `/announcements` belongs to every role; `/reports/:reportId` stays open to everyone for old reports.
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

/** Every page, without the layout (tests render these with a fake session). */
export const pageRoutes = (
  <>
    <Route path="/login" element={<LoginPage />} />
    <Route path="/register" element={<RegisterPage />} />
    <Route path="/verify-email" element={<VerifyEmailPage />} />
    <Route path="/forgot-password" element={<ForgotPasswordPage />} />
    <Route path="/reset-password" element={<ResetPasswordPage />} />
    <Route
      path="/"
      element={
        <ProtectedRoute>
          <HomePage />
        </ProtectedRoute>
      }
    />
    <Route
      path="/analyze"
      element={
        <ProtectedRoute>
          <UserRoute><AnalyzePage /></UserRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/analyze/batch"
      element={
        <ProtectedRoute>
          <UserRoute><BatchAnalyzePage /></UserRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/providers"
      element={
        <ProtectedRoute>
          <UserRoute><ProvidersPage /></UserRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/cache"
      element={
        <ProtectedRoute>
          <UserRoute><CachePage /></UserRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/settings/api-keys"
      element={
        <ProtectedRoute>
          <UserRoute><ApiKeysPage /></UserRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/settings/api-keys/guides/:providerId"
      element={
        <ProtectedRoute>
          <UserRoute><ProviderGuidePage /></UserRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/settings/account"
      element={
        <ProtectedRoute>
          <StoredAccountRoute><AccountSettingsPage /></StoredAccountRoute>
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
          <AdminRoute><UsersPage /></AdminRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/announcements"
      element={
        <ProtectedRoute>
          <AnnouncementsPage />
        </ProtectedRoute>
      }
    />
    {/* The former address of the manager's announcement page. */}
    <Route path="/admin/announcement" element={<Navigate to="/announcements" replace />} />
    <Route
      path="/admin/managers"
      element={
        <ProtectedRoute>
          <AdminRoute only="system"><AccountsPage key="managers" kind="managers" /></AdminRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/admin/accounts"
      element={
        <ProtectedRoute>
          <AdminRoute only="system"><AccountsPage key="accounts" kind="accounts" /></AdminRoute>
        </ProtectedRoute>
      }
    />
    <Route
      path="/admin/audit"
      element={
        <ProtectedRoute>
          <AdminRoute><AuditPage /></AdminRoute>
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
  </>
);

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<RealAppLayout />}>{pageRoutes}</Route>
    </Routes>
  );
}
