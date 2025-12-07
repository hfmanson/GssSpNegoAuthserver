package nl.mansoft.gssspnegoauthserver;

import java.io.File;
import java.util.concurrent.Callable;
/**
 * A sample server application that uses JGSS to do mutual authentication
 * with a client using Kerberos as the underlying mechanism. It then
 * exchanges data securely with the client.
 *
 * Every message exchanged with the client includes a 4-byte application-
 * level header that contains the big-endian integer value for the number
 * of bytes that will follow as part of the JGSS token.
 *
 * The protocol is:
 *    1.  Context establishment loop:
 *         a. client sends init sec context token to server
 *         b. server sends accept sec context token to client
 *         ....
 *    2. client sends a wrap token to the server.
 *    3. server sends a wrap token back to the client.
 *
 * Usage:  java <options> GssSpNegoAuthServer
 *
 * Example: java -Djava.security.auth.login.config=jaas-krb5.conf \
 *               GGssSpNegoAuthServer
 *
 * Add -Djava.security.krb5.conf=krb5.conf to specify application-specific
 * Kerberos configuration (different from operating system's Kerberos
 * configuration).
 */

public class GssSpNegoAuthServer  {
    //private static final int PORT = 4567;
    private static final String KEYTAB_EXT = ".keytab";
    private static final int KEYTAB_EXT_LENGTH = KEYTAB_EXT.length();
    
    public static void main(String[] args) throws Exception {

        //System.setProperty("java.security.auth.debug", "gssloginconfig");
        //System.setProperty("sun.security.krb5.debug", "true");
        //System.setProperty("sun.security.jgss.debug", "true");
        //System.setProperty("java.security.auth.login.config", "jaas.conf");
        //System.setProperty("java.security.krb5.conf", "arpa2.conf");
        if (args.length != 1) {
            System.err.println("Usage GssSpNegoAuthServer <realm>");
            return;
        }
        Callable<Object> callable = null;
        String port = System.getProperty("port");
        String realm = args[0];
        if (port != null) {
            callable = new GssServerSocketCallable(Integer.parseInt(port));
        } else {
            callable = new GssServerAmqpCallable(realm);
        }
        File directory = new File(".");
        File[] keytabs = directory.listFiles((File dir, String name) -> name.endsWith("@" + realm + KEYTAB_EXT));
        String[] names = new String[keytabs.length];
        for (int i = 0; i < keytabs.length; i++) {
            String keytab = keytabs[i].getName();
            names[i] = keytab.substring(0, keytab.length() - KEYTAB_EXT_LENGTH);
        }
        Jaas.loginAndAction("HTTP",
            names
            , callable
        );
    }
}