/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package nl.mansoft.gssspnegoauthserver;

import java.io.IOException;
import java.security.KeyStore.PrivateKeyEntry;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableEntryException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.concurrent.Callable;
import java.util.logging.Level;
import java.util.logging.Logger;
import nl.mansoft.asn1types.GssAuth;
import nl.mansoft.asn1types.NegState;
import nl.mansoft.asn1types.NegStateEnum;
import nl.mansoft.asn1types.SpnegoRespToken;
import nl.mansoft.asn1types.SpnegoToken;
import nl.mansoft.ptautils.PtaUtils;
import org.ietf.jgss.GSSContext;
import org.ietf.jgss.GSSCredential;
import org.ietf.jgss.GSSException;
import org.ietf.jgss.GSSManager;
import org.ietf.jgss.GSSName;
import org.ietf.jgss.Oid;

/**
 *
 * @author hfman
 */
public class GssServerAmqpCallable implements Callable<Object> {
    private static final boolean VERBOSE = true;
    private ChallengeResponse challengeResponse;
    private PrivateKeyEntry authenticatorPrivateKeyEntry;

    public GssServerAmqpCallable(String realm) {        
        try {
            String authenticatorPem = null;
            String domain = realm.toLowerCase();
            authenticatorPrivateKeyEntry = PtaUtils.getPrivateKeyEntry("authenticator." + domain);
            if (authenticatorPrivateKeyEntry != null) {
                authenticatorPem = PtaUtils.certificateChainToPem(authenticatorPrivateKeyEntry.getCertificateChain());
            }                
            challengeResponse = new JmsAmqp(realm, authenticatorPem);
        } catch (KeyStoreException ex) {
            Logger.getLogger(GssServerAmqpCallable.class.getName()).log(Level.SEVERE, null, ex);
        } catch (IOException ex) {
            Logger.getLogger(GssServerAmqpCallable.class.getName()).log(Level.SEVERE, null, ex);
        } catch (NoSuchAlgorithmException ex) {
            Logger.getLogger(GssServerAmqpCallable.class.getName()).log(Level.SEVERE, null, ex);
        } catch (CertificateException ex) {
            Logger.getLogger(GssServerAmqpCallable.class.getName()).log(Level.SEVERE, null, ex);
        } catch (UnrecoverableEntryException ex) {
            Logger.getLogger(GssServerAmqpCallable.class.getName()).log(Level.SEVERE, null, ex);
        }
    }

    private void writeAMQPResponse(SpnegoRespToken spnegoRespToken, GSSName gssName, X509Certificate[] webserverCertificateChain) throws Exception {
        GssAuth gssAuth = new GssAuth(spnegoRespToken, gssName);
        byte[] gssAuthToken = gssAuth.encode();
        if (VERBOSE) {
            System.out.println("Will send token of size " +
                gssAuthToken.length);
        }
        challengeResponse.publishResponse(gssAuthToken, webserverCertificateChain, authenticatorPrivateKeyEntry);
    }

    @Override
    public Object call() throws Exception {
        // Get own Kerberos credentials for accepting connection
        GSSManager manager = GSSManager.getInstance();
        Oid spnegoOid = new Oid("1.3.6.1.5.5.2");
        GSSCredential serverCreds = manager.createCredential(null,
                                         GSSCredential.DEFAULT_LIFETIME,
                                         spnegoOid,
                                         GSSCredential.ACCEPT_ONLY);
        for (;;) {
            GSSContext context = manager.createContext(
                (GSSCredential)serverCreds);
            // Do the context establishment loop
            while (!context.isEstablished()) {
                try {
                    System.out.println("Waiting for incoming connection...");
                    //channel.basicAck(delivery.getEnvelope().getDeliveryTag(), false);
                    //channel.basicCancel(ctag);
                    byte[] token = challengeResponse.getToken(authenticatorPrivateKeyEntry);

                    if (token == null) {
                        // request for authenticator certificate
                        System.out.println("Sending authenticator certificate");                        
                        challengeResponse.publishCertificate();                        
                    } else {
                        // normal challenge
                        if (VERBOSE) {
                            System.out.println("Will read input token of size " +
                                    token.length + " for processing by acceptSecContext");
                            System.out.println("token = " + PtaUtils.getHexBytes(token));
                        }

                        if (token.length == 0) {
                            if (VERBOSE) {
                                System.out.println("skipping zero length token");
                            }
                        }
                        
                        if (VERBOSE) {
                            System.out.println("acceptSecContext..");
                        }
                        X509Certificate webserverCertificateChain[] = challengeResponse.getWebserverCertificateChain();                
                        try {
                            token = context.acceptSecContext(token, 0, token.length);
                        } catch (GSSException gssException) {
                            System.out.println("Exception in acceptSecContext: " + gssException.getMessage());
                            SpnegoRespToken spnegoRespToken = new SpnegoRespToken();
                            spnegoRespToken.setNegState(new NegState(NegStateEnum.REJECT));
                            try {
                                writeAMQPResponse(spnegoRespToken, null, webserverCertificateChain);
                            } catch (IOException ex) {
                                Logger.getLogger(GssSpNegoAuthServer.class.getName()).log(Level.SEVERE, null, ex);
                            } catch (GSSException ex) {
                                Logger.getLogger(GssSpNegoAuthServer.class.getName()).log(Level.SEVERE, null, ex);
                            }
                        }

                        // Send a token to the peer if one was generated by
                        // acceptSecContext
                        if (token != null) {
                            try {
                                SpnegoToken spnegoToken = new SpnegoToken(token);
                                SpnegoRespToken spnegoRespToken = spnegoToken.getSpnegoRespToken();
                                GSSName gssName = context.isEstablished() ? context.getSrcName() : null;
                                writeAMQPResponse(spnegoRespToken, gssName, webserverCertificateChain);
                            } catch (IOException ex) {
                                Logger.getLogger(GssSpNegoAuthServer.class.getName()).log(Level.SEVERE, null, ex);
                            } catch (GSSException ex) {
                                Logger.getLogger(GssSpNegoAuthServer.class.getName()).log(Level.SEVERE, null, ex);
                            }
                        }                        
                    }
                } catch (RuntimeException e) {
                    System.out.println(" [.] " + e);
                } finally {
                }
            }
            if (context.isEstablished()) {
                System.out.println("Context Established!");
                System.out.println("Client principal is " + context.getSrcName());
                System.out.println("Server principal is " + context.getTargName());

                /*
                * If mutual authentication did not take place, then
                * only the client was authenticated to the
                * server. Otherwise, both client and server were
                * authenticated to each other.
                */
                if (context.getMutualAuthState()) {
                    System.out.println("Mutual authentication took place!");
                }
            } else {
                System.out.println("Context NOT Established!");
            }
            context.dispose();
        }
    }
}
