/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package nl.mansoft.gssspnegoauthserver;

import jakarta.jms.Connection;
import jakarta.jms.Destination;
import jakarta.jms.ExceptionListener;
import jakarta.jms.JMSException;
import jakarta.jms.MessageProducer;
import jakarta.jms.Session;
import java.security.KeyStore;
import java.security.KeyStore.PrivateKeyEntry;
import java.security.cert.X509Certificate;
import java.util.logging.Level;
import java.util.logging.Logger;
import nl.mansoft.ptautils.EncryptedMessage;
import nl.mansoft.ptautils.PlainMessage;
import nl.mansoft.ptautils.PtaUtils;
import org.xbill.DNS.SRVRecord;

/**
 *
 * @author hfman
 */
public class JmsAmqp implements ChallengeResponse {
    private Connection connection;
    private Session session;
    private MessageProducer messageProducer;
    private Destination responseQueue;
    private String authenticatorPem;
    private EncryptedMessage encryptedMessage;
    
    public JmsAmqp(String realm, String authenticatorPem) {
        try {
            this.authenticatorPem = authenticatorPem;
/*            
            // The configuration for the Qpid InitialContextFactory has been supplied in
            // a jndi.properties file in the classpath, which results in it being picked
            // up automatically by the InitialContext constructor.
            Context context = new InitialContext();
            String jndiName = Boolean.parseBoolean(System.getProperty("use-amqps", "false")) ? "amqpsFactoryLookup" : "amqpFactoryLookup";
            ConnectionFactory factory = (ConnectionFactory) context.lookup(jndiName);

            connection = factory.createConnection(System.getProperty("USER"), System.getProperty("PASSWORD"));
*/
            String testRealm = System.getProperty("test-realm");
            String testHost = System.getProperty("test-host");
            String strPort = System.getProperty("test-port");
            int testPort = strPort == null ? 5672 : Integer.parseInt(strPort);
            SRVRecord srvRecord = PtaUtils.getSRVRecord("_amqp._tcp.", realm, testRealm, testHost, testPort);
            connection = PtaUtils.getConnection(srvRecord);
            connection.setExceptionListener(new MyExceptionListener());
            connection.start();

            session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
            Destination queue = session.createQueue("realm/" + realm);

            encryptedMessage = new EncryptedMessage(session.createConsumer(queue));
            messageProducer = session.createProducer(null);
        } catch (Exception ex) {
            Logger.getLogger(JmsAmqp.class.getName()).log(Level.SEVERE, null, ex);
        }

    }

    @Override
    public byte[] getToken(PrivateKeyEntry authenticatorPrivateKeyEntry) throws Exception
    {
        byte[] token = null;
        if (encryptedMessage.receive()) {
            responseQueue = encryptedMessage.getJMSReplyTo();
            if (!encryptedMessage.isEmpty()) {
                token = encryptedMessage.decrypt(authenticatorPrivateKeyEntry, getWebserverCertificateChain()[0]);                
            }
        } else {
            System.out.println("[SERVER] Response was not received.");
        }
        return token;
    }
    
    @Override
    public X509Certificate[] getWebserverCertificateChain() throws Exception
    {
        return encryptedMessage.getWebserverCertificateChain();
    }
    
    @Override
    public void publishResponse(byte[] challengeResponse, X509Certificate[] webserverCertificateChain, KeyStore.PrivateKeyEntry authenticatorPrivateKeyEntry) throws Exception {
        PlainMessage plainMessage = new PlainMessage(session, messageProducer, encryptedMessage.getJMSMessageID());
        plainMessage.sign(authenticatorPrivateKeyEntry.getPrivateKey(), challengeResponse);
        plainMessage.encrypt(webserverCertificateChain, challengeResponse);
        plainMessage.send(responseQueue);
    }

    @Override
    public void publishCertificate() throws Exception {
        PlainMessage plainMessage = new PlainMessage(session, messageProducer, encryptedMessage.getJMSMessageID());
        plainMessage.setCertificatePropery(authenticatorPem);
        plainMessage.send(responseQueue);
    }
    
    private static class MyExceptionListener implements ExceptionListener {
        @Override
        public void onException(JMSException exception) {
            System.out.println("[SERVER] Connection ExceptionListener fired, exiting.");
            exception.printStackTrace(System.out);
            System.exit(1);
        }
    }
}
