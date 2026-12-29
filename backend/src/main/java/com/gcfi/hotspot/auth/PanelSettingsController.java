package com.gcfi.hotspot.auth;

import java.util.Locale;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class PanelSettingsController {

    private final String companyCode;

    PanelSettingsController(@Value("${gcfi.panel.company-code}") String companyCode) {
        this.companyCode = companyCode.strip().toLowerCase(Locale.ROOT);
        if (!this.companyCode.matches("[a-z0-9][a-z0-9-]{0,62}")) {
            throw new IllegalArgumentException("Le code entreprise du panel est invalide.");
        }
    }

    @GetMapping("/panel/settings")
    ResponseEntity<Map<String, String>> settings() {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(Map.of("companyCode", companyCode));
    }
}
