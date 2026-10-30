declare module 'intuit-oauth' {
  export interface IntuitToken {
    access_token: string;
    refresh_token: string;
    expires_in: number;
    /** Seconds until the refresh token itself expires (Intuit: 100 days from issue). */
    x_refresh_token_expires_in?: number;
    token_type?: string;
    realmId: string;
  }

  export default class OAuthClient {
    constructor(options: {
      clientId: string;
      clientSecret: string;
      environment: string;
      redirectUri: string;
    });

    static scopes: {
      Accounting: string;
      Payment: string;
      Payroll: string;
      TimeTracking: string;
      Benefits: string;
      Profile: string;
      Email: string;
      Phone: string;
      Address: string;
      OpenId: string;
    };

    /** QuickBooks API base URLs (with trailing slash) per environment. */
    static environment: { sandbox: string; production: string };

    /** Returns the authorization URL (a string at runtime; typed loosely upstream). */
    authorizeUri(options: {
      scope: string[];
      state: string;
    }): { url: string } | string;

    createToken(url: string): Promise<{ token: IntuitToken }>;

    refreshToken(): Promise<any>;
    refreshUsingToken(refreshToken: string): Promise<{ token: IntuitToken }>;
    revoke(options: { token: string }): Promise<any>;

    // Add more methods as needed
  }
}
