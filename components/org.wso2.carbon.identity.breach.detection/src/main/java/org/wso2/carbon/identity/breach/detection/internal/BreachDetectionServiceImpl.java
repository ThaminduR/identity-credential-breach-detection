/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.breach.detection.internal;

import org.wso2.carbon.identity.breach.detection.config.BreachDetectionConfig;
import org.wso2.carbon.identity.breach.detection.engine.SourceRegistry;
import org.wso2.carbon.identity.breach.detection.mgt.BreachDetectionService;
import org.wso2.carbon.identity.breach.detection.mgt.BreachDetectionStatus;
import org.wso2.carbon.identity.breach.detection.mgt.EnforcementStatus;
import org.wso2.carbon.identity.breach.detection.mgt.SourceState;
import org.wso2.carbon.identity.breach.detection.mgt.SourceView;
import org.wso2.carbon.identity.breach.detection.source.LocalBlocklistSource;
import org.wso2.carbon.identity.breach.source.BreachSource;
import org.wso2.carbon.identity.breach.source.SourceStatus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Assembles what an administrator sees.
 * <p>
 * Every source owns its own enablement and its own configuration surface, so this reports what the bound
 * sources say about themselves rather than reading a central policy. A source that is not installed cannot
 * appear at all, which is why there is no longer any notion of a source being named but missing.
 */
public class BreachDetectionServiceImpl implements BreachDetectionService {

    @Override
    public BreachDetectionStatus getStatus(String tenantDomain) {

        BreachDetectionDataHolder holder = BreachDetectionDataHolder.getInstance();
        SourceRegistry registry = holder.getSourceRegistry();
        BreachDetectionConfig config = BreachDetectionConfig.getInstance();

        List<SourceView> views = new ArrayList<>();
        int enabledCount = 0;
        int readyCount = 0;

        for (BreachSource source : registry.installed()) {
            boolean enabled = safeIsEnabled(source, tenantDomain);
            SourceView view = toView(source, enabled, tenantDomain);
            views.add(view);
            if (enabled) {
                enabledCount++;
                if (view.getState() == SourceState.READY) {
                    readyCount++;
                }
            }
        }

        return new BreachDetectionStatus(tenantDomain, config.isEnabledAtDeployment(), enabledCount > 0,
                resolveStatus(config, enabledCount, readyCount), views,
                SourceConfigurator.orphanedNamespaces(registry));
    }

    @Override
    public String reloadSources() {

        BreachDetectionConfig.reload();
        SourceRegistry registry = BreachDetectionDataHolder.getInstance().getSourceRegistry();
        SourceConfigurator.configureAll(registry);
        LocalBlocklistSource localList = BreachDetectionDataHolder.getInstance().getLocalBlocklistSource();
        String listOutcome = localList == null ? "No local blocklist source is present." : localList.reload();

        return "Reconfigured " + registry.installed().size() + " bound sources. " + listOutcome;
    }

    private EnforcementStatus resolveStatus(BreachDetectionConfig config, int enabledCount, int readyCount) {

        if (!config.isEnabledAtDeployment()) {
            return EnforcementStatus.DISABLED;
        }
        if (enabledCount == 0) {
            return EnforcementStatus.OFF;
        }
        if (readyCount == 0) {
            // Every source this organization switched on is currently unable to answer.
            return EnforcementStatus.NOT_ENFORCING;
        }

        return readyCount == enabledCount ? EnforcementStatus.ENFORCING : EnforcementStatus.DEGRADED;
    }

    private SourceView toView(BreachSource source, boolean enabled, String tenantDomain) {

        SourceView.Builder builder = SourceView.builder(source.getId())
                .installed(true)
                .enabled(enabled)
                .displayName(source.getDescriptor().getDisplayName())
                .description(source.getDescriptor().getDescription())
                .vendor(source.getDescriptor().getVendor().orElse(null))
                .documentationUrl(source.getDescriptor().getDocumentationUrl().orElse(null))
                .privacyNotice(source.getDescriptor().getPrivacyNotice().orElse(null))
                .priority(source.getPriority())
                .capabilities(source.getCapabilities())
                .properties(source.getProperties())
                .stats(BreachDetectionDataHolder.getInstance().getMetrics()
                        .snapshot(tenantDomain, source.getId()));

        try {
            builder.failurePolicy(source.getFailureAction(tenantDomain).name().toLowerCase());
        } catch (Throwable t) {
            builder.failurePolicy("allow");
        }

        SourceStatus status;
        try {
            status = source.getStatus(tenantDomain);
        } catch (Throwable t) {
            status = SourceStatus.builder(SourceStatus.State.UNAVAILABLE)
                    .summary("The source failed to report its status.")
                    .build();
        }
        builder.facts(status.getFacts()).summary(status.getSummary().orElse(null));

        if (!enabled) {
            return builder.state(SourceState.OFF).build();
        }
        switch (status.getState()) {
            case READY:
                return builder.state(SourceState.READY).build();
            case NOT_CONFIGURED:
                return builder.state(SourceState.NOT_CONFIGURED).build();
            default:
                return builder.state(SourceState.UNAVAILABLE).build();
        }
    }

    private boolean safeIsEnabled(BreachSource source, String tenantDomain) {

        try {
            return source.isEnabled(tenantDomain);
        } catch (Throwable t) {
            return false;
        }
    }
}
