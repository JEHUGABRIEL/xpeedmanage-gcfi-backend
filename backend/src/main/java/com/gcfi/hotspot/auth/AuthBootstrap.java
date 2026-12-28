package com.gcfi.hotspot.auth;

import java.io.Console;
import java.nio.CharBuffer;
import java.util.Arrays;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;

public final class AuthBootstrap {

    private AuthBootstrap() {}

    public static void run(String[] arguments, SpringApplication application) {
        if (arguments.length != 5) {
            throw new IllegalArgumentException(
                    "Usage : bootstrap-admin <code-entreprise> <nom-entreprise> <e-mail> <nom>");
        }

        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException("Utilisez un terminal interactif pour saisir le mot de passe.");
        }

        char[] password = console.readPassword("Mot de passe du premier propriétaire : ");
        if (password == null) {
            throw new IllegalArgumentException("Mot de passe requis.");
        }
        try {
            application.setWebApplicationType(WebApplicationType.NONE);
            try (var context = application.run()) {
                context.getBean(AuthService.class).bootstrap(
                        arguments[1], arguments[2], arguments[3], arguments[4], CharBuffer.wrap(password));
            }
            console.printf("Entreprise initialisée et compte propriétaire créé.%n");
        } finally {
            Arrays.fill(password, '\0');
        }
    }
}
