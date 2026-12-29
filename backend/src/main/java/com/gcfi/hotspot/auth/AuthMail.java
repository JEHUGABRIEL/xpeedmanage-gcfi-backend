package com.gcfi.hotspot.auth;

import java.net.URI;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import jakarta.annotation.PreDestroy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;

import com.gcfi.hotspot.auth.AuthService.AuthFailure;

@Component
class AuthMail {

    private static final Logger LOG = LoggerFactory.getLogger(AuthMail.class);
    private final ObjectProvider<JavaMailSender> sender;
    private final ApplicationEventPublisher events;
    private final String from;
    private final URI panelUrl;
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(1, 2, 30, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(32), Thread.ofPlatform().daemon(true).name("auth-mail-", 0).factory());

    AuthMail(ObjectProvider<JavaMailSender> sender, ApplicationEventPublisher events,
            @Value("${gcfi.auth.mail.from:}") String from, @Value("${gcfi.auth.public-url:}") URI panelUrl) {
        this.sender = sender;
        this.events = events;
        this.from = from;
        this.panelUrl = panelUrl;
    }

    void requireConfigured() {
        if (from.isBlank() || sender.getIfAvailable() == null || panelUrl == null
                || !"https".equalsIgnoreCase(panelUrl.getScheme()) || panelUrl.getHost() == null
                || panelUrl.getUserInfo() != null || panelUrl.getRawQuery() != null || panelUrl.getRawFragment() != null) {
            throw new AuthFailure(HttpStatus.INTERNAL_SERVER_ERROR, "Le service de messagerie est indisponible.");
        }
    }

    String panelLink(String suffix) {
        return panelUrl.toASCIIString() + suffix;
    }

    void enqueue(String email, String subject, String body) {
        events.publishEvent(new OutgoingMail(email, subject, body));
    }

    @TransactionalEventListener
    void sendAfterCommit(OutgoingMail mail) {
        try {
            executor.execute(() -> send(mail));
        } catch (RejectedExecutionException ignored) {
            LOG.warn("File de messagerie d’authentification saturée.");
        }
    }

    private void send(OutgoingMail mail) {
        try {
            var message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(mail.email());
            message.setSubject(mail.subject());
            message.setText(mail.body());
            sender.getObject().send(message);
        } catch (RuntimeException e) {
            LOG.warn("Envoi d’un courriel d’authentification impossible ({})", e.getClass().getSimpleName());
        }
    }

    @PreDestroy
    void shutdown() {
        executor.shutdown();
    }

    private record OutgoingMail(String email, String subject, String body) {}
}
