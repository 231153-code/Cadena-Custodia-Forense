package org.example.sustcustodia.audit;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@EnableConfigurationProperties(ForensicAuditProperties.class)
public class ForensicAuditConfiguration {
}
