export const metadata = {
  title: 'AIGENT-SECURITY Dashboard',
  description: 'AIGENT-SECURITY security posture',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
