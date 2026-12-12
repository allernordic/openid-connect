export const metadata = { title: '@aller/openid-connect with Next.js' };

/**
 * @param {{children: import('react').ReactNode}} props
 */
export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
