// Bastion Zero - Content Script
// Script injecté dans toutes les pages pour l'analyse locale

class BastionZeroContentScript {
    constructor() {
        this.isEnabled = true;
        this.pageAnalysis = {
            suspiciousElements: [],
            formFields: [],
            externalLinks: [],
            scripts: [],
            riskScore: 0
        };
        
        this.initializeContentScript();
    }

    async initializeContentScript() {
        try {
            // Vérifier si l'extension est activée
            const settings = await this.getSettings();
            this.isEnabled = settings.isEnabled;
            
            if (!this.isEnabled) return;
            
            // Analyser la page actuelle
            this.analyzePage();
            
            // Surveiller les changements dynamiques
            this.setupMutationObserver();
            
            // Écouter les messages du background script
            this.setupMessageListener();
            
            console.log('Bastion Zero Content Script initialisé');
            
        } catch (error) {
            console.error('Erreur initialisation content script:', error);
        }
    }

    async getSettings() {
        return new Promise((resolve) => {
            chrome.runtime.sendMessage({ type: 'GET_SETTINGS' }, (response) => {
                resolve(response || { isEnabled: true });
            });
        });
    }

    analyzePage() {
        try {
            // Analyser les formulaires suspects
            this.analyzeFormFields();
            
            // Analyser les liens externes
            this.analyzeExternalLinks();
            
            // Analyser les scripts suspects
            this.analyzeScripts();
            
            // Détecter les éléments de phishing
            this.detectPhishingElements();
            
            // Calculer le score de risque
            this.calculateRiskScore();
            
            // Envoyer les résultats au background script
            this.reportAnalysis();
            
        } catch (error) {
            console.error('Erreur analyse de page:', error);
        }
    }

    analyzeFormFields() {
        const forms = document.querySelectorAll('form');
        const suspiciousFields = [];
        
        forms.forEach(form => {
            const inputs = form.querySelectorAll('input, select, textarea');
            const formData = {
                action: form.action || window.location.href,
                method: form.method || 'GET',
                fields: []
            };
            
            inputs.forEach(input => {
                const fieldInfo = {
                    type: input.type || input.tagName.toLowerCase(),
                    name: input.name || '',
                    id: input.id || '',
                    placeholder: input.placeholder || '',
                    required: input.required
                };
                
                formData.fields.push(fieldInfo);
                
                // Détecter les champs suspects
                if (this.isSuspiciousField(fieldInfo)) {
                    suspiciousFields.push({
                        element: input,
                        reason: this.getSuspiciousReason(fieldInfo),
                        severity: this.getFieldSeverity(fieldInfo)
                    });
                }
            });
            
            this.pageAnalysis.formFields.push(formData);
        });
        
        this.pageAnalysis.suspiciousElements.push(...suspiciousFields);
    }

    isSuspiciousField(fieldInfo) {
        const suspiciousPatterns = [
            /password/i,
            /credit.?card/i,
            /cvv|cvc/i,
            /ssn|social.?security/i,
            /bank.?account/i,
            /pin.?code/i,
            /security.?code/i,
            /verification.?code/i
        ];
        
        const fieldText = `${fieldInfo.name} ${fieldInfo.id} ${fieldInfo.placeholder}`.toLowerCase();
        
        return suspiciousPatterns.some(pattern => pattern.test(fieldText));
    }

    getSuspiciousReason(fieldInfo) {
        const fieldText = `${fieldInfo.name} ${fieldInfo.id} ${fieldInfo.placeholder}`.toLowerCase();
        
        if (/password/i.test(fieldText)) return 'Champ mot de passe détecté';
        if (/credit.?card/i.test(fieldText)) return 'Champ carte de crédit détecté';
        if (/cvv|cvc/i.test(fieldText)) return 'Champ code de sécurité détecté';
        if (/ssn|social.?security/i.test(fieldText)) return 'Champ numéro de sécurité sociale détecté';
        if (/bank.?account/i.test(fieldText)) return 'Champ compte bancaire détecté';
        
        return 'Champ sensible détecté';
    }

    getFieldSeverity(fieldInfo) {
        const fieldText = `${fieldInfo.name} ${fieldInfo.id} ${fieldInfo.placeholder}`.toLowerCase();
        
        if (/credit.?card|cvv|cvc|bank.?account/i.test(fieldText)) return 'high';
        if (/password|ssn|social.?security/i.test(fieldText)) return 'medium';
        
        return 'low';
    }

    analyzeExternalLinks() {
        const links = document.querySelectorAll('a[href]');
        const currentDomain = window.location.hostname;
        
        links.forEach(link => {
            try {
                const url = new URL(link.href, window.location.href);
                
                if (url.hostname !== currentDomain) {
                    const linkInfo = {
                        url: url.href,
                        domain: url.hostname,
                        text: link.textContent.trim(),
                        suspicious: this.isSuspiciousLink(url, link)
                    };
                    
                    this.pageAnalysis.externalLinks.push(linkInfo);
                    
                    if (linkInfo.suspicious) {
                        this.pageAnalysis.suspiciousElements.push({
                            element: link,
                            reason: 'Lien externe suspect',
                            severity: 'medium'
                        });
                    }
                }
            } catch (error) {
                // URL invalide, ignorer
            }
        });
    }

    isSuspiciousLink(url, element) {
        // Vérifier les domaines suspects
        const suspiciousDomains = [
            /bit\.ly|tinyurl|t\.co/i,
            /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/, // Adresses IP
            /[a-z0-9]+-[a-z0-9]+-[a-z0-9]+\./i // Domaines générés
        ];
        
        if (suspiciousDomains.some(pattern => pattern.test(url.hostname))) {
            return true;
        }
        
        // Vérifier les textes trompeurs
        const linkText = element.textContent.toLowerCase();
        const suspiciousTexts = [
            /click.?here|cliquez.?ici/i,
            /urgent|urgence/i,
            /verify.?account|vérifier.?compte/i,
            /suspended|suspendu/i,
            /security.?alert|alerte.?sécurité/i
        ];
        
        return suspiciousTexts.some(pattern => pattern.test(linkText));
    }

    analyzeScripts() {
        const scripts = document.querySelectorAll('script');
        
        scripts.forEach(script => {
            const scriptInfo = {
                src: script.src || 'inline',
                content: script.src ? null : script.textContent,
                suspicious: false
            };
            
            // Analyser les scripts inline suspects
            if (!script.src && script.textContent) {
                scriptInfo.suspicious = this.isSuspiciousScript(script.textContent);
                
                if (scriptInfo.suspicious) {
                    this.pageAnalysis.suspiciousElements.push({
                        element: script,
                        reason: 'Script suspect détecté',
                        severity: 'high'
                    });
                }
            }
            
            this.pageAnalysis.scripts.push(scriptInfo);
        });
    }

    isSuspiciousScript(scriptContent) {
        const suspiciousPatterns = [
            /keylogger|keypress|keydown/i,
            /document\.cookie/i,
            /localStorage|sessionStorage/i,
            /eval\s*\(/i,
            /atob|btoa/i, // Encodage base64
            /fromCharCode/i,
            /iframe.*style.*display.*none/i
        ];
        
        return suspiciousPatterns.some(pattern => pattern.test(scriptContent));
    }

    detectPhishingElements() {
        // Détecter les éléments visuels de phishing
        this.detectFakeLoginForms();
        this.detectUrgencyIndicators();
        this.detectBrandImpersonation();
    }

    detectFakeLoginForms() {
        const loginForms = document.querySelectorAll('form');
        
        loginForms.forEach(form => {
            const hasPasswordField = form.querySelector('input[type="password"]');
            const hasUsernameField = form.querySelector('input[type="email"], input[type="text"]');
            
            if (hasPasswordField && hasUsernameField) {
                // Vérifier si c'est un formulaire de connexion légitime
                const formAction = form.action || window.location.href;
                const currentDomain = window.location.hostname;
                
                try {
                    const actionUrl = new URL(formAction, window.location.href);
                    
                    if (actionUrl.hostname !== currentDomain) {
                        this.pageAnalysis.suspiciousElements.push({
                            element: form,
                            reason: 'Formulaire de connexion vers domaine externe',
                            severity: 'high'
                        });
                    }
                } catch (error) {
                    // URL invalide
                }
            }
        });
    }

    detectUrgencyIndicators() {
        const textElements = document.querySelectorAll('p, div, span, h1, h2, h3, h4, h5, h6');
        const urgencyPatterns = [
            /urgent|urgence/i,
            /immediate|immédiat/i,
            /expire|expir/i,
            /suspend|suspen/i,
            /verify.?now|vérifier.?maintenant/i,
            /act.?now|agir.?maintenant/i,
            /limited.?time|temps.?limité/i
        ];
        
        textElements.forEach(element => {
            const text = element.textContent;
            
            if (urgencyPatterns.some(pattern => pattern.test(text))) {
                this.pageAnalysis.suspiciousElements.push({
                    element: element,
                    reason: 'Indicateur d\'urgence détecté',
                    severity: 'medium'
                });
            }
        });
    }

    detectBrandImpersonation() {
        const knownBrands = [
            'paypal', 'amazon', 'google', 'microsoft', 'apple',
            'facebook', 'twitter', 'instagram', 'linkedin',
            'bank', 'banque', 'crédit', 'visa', 'mastercard'
        ];
        
        const pageText = document.body.textContent.toLowerCase();
        const currentDomain = window.location.hostname.toLowerCase();
        
        knownBrands.forEach(brand => {
            if (pageText.includes(brand) && !currentDomain.includes(brand)) {
                // Possible usurpation de marque
                this.pageAnalysis.suspiciousElements.push({
                    element: document.body,
                    reason: `Possible usurpation de la marque ${brand}`,
                    severity: 'high'
                });
            }
        });
    }

    calculateRiskScore() {
        let score = 0;
        
        this.pageAnalysis.suspiciousElements.forEach(element => {
            switch (element.severity) {
                case 'high':
                    score += 30;
                    break;
                case 'medium':
                    score += 15;
                    break;
                case 'low':
                    score += 5;
                    break;
            }
        });
        
        // Facteurs additionnels
        if (this.pageAnalysis.formFields.length > 0) score += 10;
        if (this.pageAnalysis.externalLinks.length > 5) score += 5;
        if (this.pageAnalysis.scripts.some(s => s.suspicious)) score += 20;
        
        this.pageAnalysis.riskScore = Math.min(score, 100);
    }

    setupMutationObserver() {
        const observer = new MutationObserver((mutations) => {
            let shouldReanalyze = false;
            
            mutations.forEach(mutation => {
                if (mutation.type === 'childList' && mutation.addedNodes.length > 0) {
                    // Vérifier si des éléments importants ont été ajoutés
                    mutation.addedNodes.forEach(node => {
                        if (node.nodeType === Node.ELEMENT_NODE) {
                            if (node.tagName === 'FORM' || 
                                node.tagName === 'SCRIPT' || 
                                node.querySelector('form, script')) {
                                shouldReanalyze = true;
                            }
                        }
                    });
                }
            });
            
            if (shouldReanalyze) {
                // Délai pour éviter les analyses trop fréquentes
                clearTimeout(this.reanalysisTimeout);
                this.reanalysisTimeout = setTimeout(() => {
                    this.analyzePage();
                }, 1000);
            }
        });
        
        observer.observe(document.body, {
            childList: true,
            subtree: true
        });
    }

    setupMessageListener() {
        chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
            switch (message.type) {
                case 'GET_PAGE_ANALYSIS':
                    sendResponse(this.pageAnalysis);
                    break;
                case 'REANALYZE_PAGE':
                    this.analyzePage();
                    sendResponse({ success: true });
                    break;
                case 'HIGHLIGHT_THREATS':
                    this.highlightThreats();
                    sendResponse({ success: true });
                    break;
            }
        });
    }

    reportAnalysis() {
        // Envoyer l'analyse au background script
        chrome.runtime.sendMessage({
            type: 'PAGE_ANALYSIS_RESULT',
            url: window.location.href,
            analysis: {
                riskScore: this.pageAnalysis.riskScore,
                suspiciousElementsCount: this.pageAnalysis.suspiciousElements.length,
                hasFormFields: this.pageAnalysis.formFields.length > 0,
                hasExternalLinks: this.pageAnalysis.externalLinks.length > 0,
                hasSuspiciousScripts: this.pageAnalysis.scripts.some(s => s.suspicious)
            }
        });
    }

    highlightThreats() {
        // Surligner les éléments suspects sur la page
        this.pageAnalysis.suspiciousElements.forEach((item, index) => {
            if (item.element && item.element.parentNode) {
                const highlight = document.createElement('div');
                highlight.className = 'bastion-zero-highlight';
                highlight.style.cssText = `
                    position: absolute;
                    border: 2px solid #ef4444;
                    background: rgba(239, 68, 68, 0.1);
                    pointer-events: none;
                    z-index: 999999;
                    border-radius: 4px;
                `;
                
                const rect = item.element.getBoundingClientRect();
                highlight.style.top = (rect.top + window.scrollY) + 'px';
                highlight.style.left = (rect.left + window.scrollX) + 'px';
                highlight.style.width = rect.width + 'px';
                highlight.style.height = rect.height + 'px';
                
                document.body.appendChild(highlight);
                
                // Supprimer le surlignage après 5 secondes
                setTimeout(() => {
                    if (highlight.parentNode) {
                        highlight.parentNode.removeChild(highlight);
                    }
                }, 5000);
            }
        });
    }
}

// Initialiser le content script
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        new BastionZeroContentScript();
    });
} else {
    new BastionZeroContentScript();
}

