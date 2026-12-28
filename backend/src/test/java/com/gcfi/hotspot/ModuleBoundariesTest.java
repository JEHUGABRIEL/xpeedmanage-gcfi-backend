package com.gcfi.hotspot;

import org.junit.jupiter.api.Test;
import org.springframework.modulith.core.ApplicationModules;

import static org.assertj.core.api.Assertions.assertThat;

class ModuleBoundariesTest {

    @Test
    void detectsExactlyTheApprovedModulesAndVerifiesTheirBoundaries() {
        var modules = ApplicationModules.of(HotspotApplication.class);

        assertThat(modules)
                .extracting(module -> module.getIdentifier().toString())
                .containsExactlyInAnyOrder(
                        "identity", "routers", "pricing", "tickets", "sales",
                        "payments", "dashboard", "reports", "audit", "auth");

        modules.verify();
    }
}
