import type { Metadata } from "next";
import { Suspense } from "react";
import { Barlow_Condensed, IBM_Plex_Mono, Newsreader } from "next/font/google";
import CanaryApp from "@/features/canary/CanaryApp";
import "./globals.css";

const display = Barlow_Condensed({
  subsets: ["latin"],
  weight: ["500", "600", "700", "800", "900"],
  variable: "--font-display",
  display: "swap",
});

const body = Newsreader({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-body",
  display: "swap",
});

const mono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-mono-ui",
  display: "swap",
});

export const metadata: Metadata = {
  title: "Canary — The Confidential Record",
  description: "Encrypted public-interest reporting with provable authorship and private STRK20 rewards.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${display.variable} ${body.variable} ${mono.variable}`}>
      <body>
        <Suspense fallback={<main id="main-content" />}> <CanaryApp /> </Suspense>
        {children}
      </body>
    </html>
  );
}
