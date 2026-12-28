package com.gcfi.hotspot;

import com.gcfi.hotspot.auth.AuthBootstrap;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class HotspotApplication {

    public static void main(String[] args) {
        var application = new SpringApplication(HotspotApplication.class);
        if (args.length > 0 && args[0].equals("bootstrap-admin")) {
            AuthBootstrap.run(args, application);
            return;
        }
        application.run(args);
    }
}
