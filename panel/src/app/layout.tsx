import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "QBank · Panel PQC",
  description: "Panel de métricas OE1–OE5 de QBank",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="es" data-theme="light" data-accent="neutral" suppressHydrationWarning>
      <body>{children}</body>
    </html>
  );
}
