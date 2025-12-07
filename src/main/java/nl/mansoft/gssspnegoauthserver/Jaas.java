/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package nl.mansoft.gssspnegoauthserver;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import com.sun.security.auth.callback.TextCallbackHandler;
import java.security.Principal;
import java.security.PrivilegedActionException;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.Callable;
import javax.security.auth.login.Configuration;
import javax.security.auth.login.LoginContext;
import javax.security.auth.login.LoginException;

public class Jaas {
    private static final boolean VERBOSE = false;
    private static final Set<LoginContext> contexts = new HashSet<>();

    static void login(String name, Subject subject, CallbackHandler callbackHandler, Configuration config) throws LoginException {
        // Create a LoginContext with a callback handler
        LoginContext context = new LoginContext(name, subject, callbackHandler, config);

        // Perform authentication
        context.login();
        contexts.add(context);

    }

    public static Object loginAndAction(String service, String[] names, Callable action)
        throws LoginException, PrivilegedActionException {

        // Create a callback handler
        CallbackHandler callbackHandler = new TextCallbackHandler();
        DynamicConfiguration dynamicConfiguration = new DynamicConfiguration(service);
        Subject subject = new Subject();
        try {
            for (String name: names) {
                login(name, subject, callbackHandler, dynamicConfiguration);
            }
            //login("server.local", subject, callbackHandler, dynamicConfiguration);
        } catch (LoginException e) {
            System.err.println("Login failed");
            e.printStackTrace();
            System.exit(-1);
        }

        if (VERBOSE) {
            System.out.println(subject.toString());
        } else {
            String principals = "Authenticated principals: ";
            for (Principal principal : subject.getPrincipals()) {
                principals += principal.getName() + " ";
            }
            System.out.println(principals);
        }

        //Object obj = Subject.doAs(subject, action);
        Object obj = Subject.callAs(subject, action);

        for (LoginContext context: contexts) {
            context.logout();
        }
        contexts.clear();
        return obj;
    }

    public static Object loginAndAction(String service, String name, Callable action)
        throws LoginException, PrivilegedActionException {
        return loginAndAction(service, new String[] { name }, action);
    }
}