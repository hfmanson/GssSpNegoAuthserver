/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Interface.java to edit this template
 */
package nl.mansoft.gssspnegoauthserver;

import java.security.KeyStore;
import java.security.cert.X509Certificate;

/**
 *
 * @author hfman
 */
public interface ChallengeResponse {
    public byte[] getToken(KeyStore.PrivateKeyEntry authenticatorPrivateKeyEntry) throws Exception;
    public X509Certificate[] getWebserverCertificateChain() throws Exception;
    public void publishResponse(byte[] challengeResponse, X509Certificate[] webserverCertificateChain, KeyStore.PrivateKeyEntry authenticatorPrivateKeyEntry) throws Exception;
    public void publishCertificate() throws Exception;
}
