/**
 * Parola sıfırlama isteği — `POST /auth/forgot-password`.
 *
 * Backend hesap var/yok fark etmeksizin aynı 202 yanıtını döner; arayüz de
 * hesabın varlığını ima etmeyen genel bir mesajla kod giriş ekranına geçer.
 * E-posta yalnızca router state ile taşınır.
 */

import { useState } from "react";
import type { FormEvent } from "react";
import { Link, useNavigate } from "react-router";

import { describeAccountError, requestPasswordReset } from "@/auth/accountApi";
import { EMAIL_MAX_LENGTH, validateEmail } from "@/auth/accountValidation";
import {
  AuthCard,
  FormAlert,
  SubmitButton,
  TextField,
} from "@/components/auth/AuthFormParts";
import type { ResetPasswordLocationState } from "./ResetPasswordPage";

export function ForgotPasswordPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [emailError, setEmailError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    setFormError(null);
    const eErr = validateEmail(email);
    setEmailError(eErr);
    if (eErr) return;

    const normalizedEmail = email.trim();
    setSubmitting(true);
    try {
      const result = await requestPasswordReset(normalizedEmail);
      const state: ResetPasswordLocationState = {
        email: normalizedEmail,
        notice: result.email_delivery === "configured" ? "requested" : "requested-no-delivery",
      };
      navigate("/reset-password", { state });
    } catch (err) {
      setFormError(describeAccountError(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthCard
      title="IOC Enricher — Parolamı Unuttum"
      description="Hesabınıza kayıtlı e-posta adresini girin. Kayıtlı bir hesap varsa parola sıfırlama kodu gönderilir."
      footer={
        <>
          <p>
            <Link to="/login" className="text-accent hover:underline">
              Giriş ekranına dön
            </Link>
          </p>
          <p>
            Kodunuz zaten var mı?{" "}
            <Link to="/reset-password" className="text-accent hover:underline">
              Parolayı sıfırla
            </Link>
          </p>
        </>
      }
    >
      <form className="space-y-4" onSubmit={handleSubmit} noValidate aria-label="Parola sıfırlama isteği">
        <TextField
          id="forgot-email"
          label="E-posta"
          type="email"
          inputMode="email"
          value={email}
          onChange={setEmail}
          autoComplete="email"
          maxLength={EMAIL_MAX_LENGTH}
          error={emailError}
        />
        {formError ? (
          <FormAlert tone="error" testId="forgot-error">
            {formError}
          </FormAlert>
        ) : null}
        <SubmitButton
          busy={submitting}
          label="Sıfırlama Kodu Gönder"
          busyLabel="Gönderiliyor…"
          testId="forgot-submit"
        />
      </form>
    </AuthCard>
  );
}
