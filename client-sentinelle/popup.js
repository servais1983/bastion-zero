// Bastion Zero - Logique de l'interface popup

class BastionZeroPopup {
    constructor() {
        this.currentTab = null;
        this.pageStatus = null;
        this.settings = {};
        
        this.initializePopup();
        this.setupEventListeners();
    }

    async initializePopup() {
        try {
            // Obtenir l'onglet actuel
            const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
            this.currentTab = tabs[0];
            
            // Charger les paramètres
            await this.loadSettings();
            
            // Obtenir le statut de la page
            await this.updatePageStatus();
            
            // Charger les statistiques
            await this.loadCommunityStats();
            
            // Mettre à jour l'interface
            this.updateUI();
            
        } catch (error) {
            console.error('Erreur lors de l\'initialisation:', error);
            this.showError('Erreur de chargement');
        }
    }

    setupEventListeners() {
        // Boutons d'action
        document.getElementById('reportThreatBtn').addEventListener('click', () => {
            this.showReportModal();
        });
        
        document.getElementById('refreshCheckBtn').addEventListener('click', () => {
            this.refreshPageCheck();
        });
        
        // Contrôles de protection
        document.getElementById('protectionToggle').addEventListener('change', (e) => {
            this.toggleProtection(e.target.checked);
        });
        
        document.getElementById('autoBlockToggle').addEventListener('change', (e) => {
            this.toggleAutoBlock(e.target.checked);
        });
        
        document.getElementById('notificationsToggle').addEventListener('change', (e) => {
            this.toggleNotifications(e.target.checked);
        });
        
        // Liens du pied de page
        document.getElementById('dashboardLink').addEventListener('click', (e) => {
            e.preventDefault();
            this.openDashboard();
        });
        
        document.getElementById('settingsLink').addEventListener('click', (e) => {
            e.preventDefault();
            this.openSettings();
        });
        
        document.getElementById('helpLink').addEventListener('click', (e) => {
            e.preventDefault();
            this.openHelp();
        });
        
        // Modal de signalement
        document.getElementById('modalClose').addEventListener('click', () => {
            this.hideReportModal();
        });
        
        document.getElementById('cancelReport').addEventListener('click', () => {
            this.hideReportModal();
        });
        
        document.getElementById('reportForm').addEventListener('submit', (e) => {
            e.preventDefault();
            this.submitThreatReport();
        });
        
        // Fermer le modal en cliquant à l'extérieur
        document.getElementById('reportModal').addEventListener('click', (e) => {
            if (e.target.id === 'reportModal') {
                this.hideReportModal();
            }
        });
    }

    async loadSettings() {
        try {
            this.settings = await chrome.storage.sync.get({
                isEnabled: true,
                autoBlock: true,
                notificationsEnabled: true,
                protectionLevel: 'standard',
                apiBaseUrl: BastionConfig.DEFAULT_API_BASE_URL
            });
            
            // Mettre à jour les contrôles
            document.getElementById('protectionToggle').checked = this.settings.isEnabled;
            document.getElementById('autoBlockToggle').checked = this.settings.autoBlock;
            document.getElementById('notificationsToggle').checked = this.settings.notificationsEnabled;
            
        } catch (error) {
            console.error('Erreur chargement paramètres:', error);
        }
    }

    async updatePageStatus() {
        try {
            if (!this.currentTab || !this.currentTab.url) {
                this.showUnknownStatus();
                return;
            }
            
            // Demander le statut au background script
            const response = await chrome.runtime.sendMessage({
                type: 'GET_PAGE_STATUS',
                tabId: this.currentTab.id
            });
            
            this.pageStatus = response;
            this.updateStatusDisplay();
            
        } catch (error) {
            console.error('Erreur mise à jour statut:', error);
            this.showUnknownStatus();
        }
    }

    updateStatusDisplay() {
        const statusCard = document.querySelector('.status-card');
        const statusIcon = document.getElementById('statusIcon');
        const statusTitle = document.getElementById('statusTitle');
        const statusDescription = document.getElementById('statusDescription');
        const statusDot = document.getElementById('statusDot');
        const threatDetails = document.getElementById('threatDetails');
        
        if (!this.pageStatus || this.pageStatus.status === 'unknown') {
            this.showUnknownStatus();
            return;
        }
        
        switch (this.pageStatus.status) {
            case 'checked':
                this.updateCheckedStatus();
                break;
            case 'unchecked':
                statusCard.className = 'status-card';
                statusIcon.textContent = '🔍';
                statusTitle.textContent = 'Page non vérifiée';
                statusDescription.textContent = 'Cliquez sur "Revérifier" pour analyser';
                statusDot.style.background = '#f59e0b';
                threatDetails.style.display = 'none';
                break;
            case 'error':
                statusCard.className = 'status-card warning';
                statusIcon.textContent = '⚠️';
                statusTitle.textContent = 'Erreur de vérification';
                statusDescription.textContent = 'Impossible de vérifier cette page';
                statusDot.style.background = '#ef4444';
                threatDetails.style.display = 'none';
                break;
        }
    }

    updateCheckedStatus() {
        const statusCard = document.querySelector('.status-card');
        const statusIcon = document.getElementById('statusIcon');
        const statusTitle = document.getElementById('statusTitle');
        const statusDescription = document.getElementById('statusDescription');
        const statusDot = document.getElementById('statusDot');
        const threatDetails = document.getElementById('threatDetails');
        
        const threatLevel = this.pageStatus.threatLevel;
        const confidence = this.pageStatus.confidence;
        
        switch (threatLevel) {
            case 'LOW':
                statusCard.className = 'status-card safe';
                statusIcon.textContent = '✅';
                statusTitle.textContent = 'Page sécurisée';
                statusDescription.textContent = 'Aucune menace détectée';
                statusDot.style.background = '#10b981';
                threatDetails.style.display = 'none';
                break;
                
            case 'MEDIUM':
                statusCard.className = 'status-card warning';
                statusIcon.textContent = '⚠️';
                statusTitle.textContent = 'Attention requise';
                statusDescription.textContent = 'Activité suspecte détectée';
                statusDot.style.background = '#f59e0b';
                this.showThreatDetails();
                break;
                
            case 'HIGH':
            case 'CRITICAL':
                statusCard.className = 'status-card danger';
                statusIcon.textContent = '🚨';
                statusTitle.textContent = 'Menace détectée';
                statusDescription.textContent = 'Site potentiellement dangereux';
                statusDot.style.background = '#ef4444';
                this.showThreatDetails();
                break;
                
            default:
                this.showUnknownStatus();
        }
    }

    showThreatDetails() {
        const threatDetails = document.getElementById('threatDetails');
        const threatType = document.getElementById('threatType');
        const threatLevel = document.getElementById('threatLevel');
        const threatConfidence = document.getElementById('threatConfidence');
        const lastChecked = document.getElementById('lastChecked');
        
        threatDetails.style.display = 'block';
        
        // Simuler des données de menace (à remplacer par les vraies données)
        threatType.textContent = 'Phishing';
        threatLevel.textContent = this.pageStatus.threatLevel;
        threatConfidence.textContent = `${Math.round(this.pageStatus.confidence * 100)}%`;
        
        if (this.pageStatus.lastChecked) {
            const date = new Date(this.pageStatus.lastChecked);
            lastChecked.textContent = date.toLocaleTimeString();
        } else {
            lastChecked.textContent = 'À l\'instant';
        }
    }

    showUnknownStatus() {
        const statusCard = document.querySelector('.status-card');
        const statusIcon = document.getElementById('statusIcon');
        const statusTitle = document.getElementById('statusTitle');
        const statusDescription = document.getElementById('statusDescription');
        const statusDot = document.getElementById('statusDot');
        const threatDetails = document.getElementById('threatDetails');
        
        statusCard.className = 'status-card';
        statusIcon.textContent = '❓';
        statusTitle.textContent = 'Statut inconnu';
        statusDescription.textContent = 'Impossible de vérifier cette page';
        statusDot.style.background = '#6b7280';
        threatDetails.style.display = 'none';
    }

    async loadCommunityStats() {
        try {
            // ✨ NOUVELLE LOGIQUE : Appel à l'API réelle ✨
            const apiBaseUrl = BastionConfig.normalizeApiBaseUrl(this.settings.apiBaseUrl);
            const response = await fetch(`${apiBaseUrl}/stats`);
            if (!response.ok) throw new Error('Réponse du serveur non OK');

            const result = await response.json();
            const community = result.data.community_metrics;
            const threatStats = result.data.threat_statistics;

            // Mettre à jour l'interface utilisateur avec les vraies données
            document.getElementById('threatsBlocked').textContent = this.formatNumber(threatStats.threats_blocked_24h || 0);
            document.getElementById('usersProtected').textContent = this.formatNumber(community.users_protected_total || 0);
            document.getElementById('reportsSubmitted').textContent = this.formatNumber(community.reports_submitted_total || 0);

        } catch (error) {
            console.error('Erreur lors du chargement des statistiques:', error);
            // En cas d'erreur, on affiche des données par défaut
            document.getElementById('threatsBlocked').textContent = '-';
            document.getElementById('usersProtected').textContent = '-';
            document.getElementById('reportsSubmitted').textContent = '-';
        }
    }

    formatNumber(num) {
        if (num >= 1000000) {
            return (num / 1000000).toFixed(1) + 'M';
        } else if (num >= 1000) {
            return (num / 1000).toFixed(1) + 'K';
        } else {
            return num.toString();
        }
    }

    async refreshPageCheck() {
        if (!this.currentTab || !this.currentTab.url) return;
        
        this.showLoading(true);
        
        try {
            // Forcer une nouvelle vérification
            await chrome.tabs.reload(this.currentTab.id);
            
            // Attendre un peu puis mettre à jour le statut
            setTimeout(async () => {
                await this.updatePageStatus();
                this.showLoading(false);
            }, 2000);
            
        } catch (error) {
            console.error('Erreur lors de la revérification:', error);
            this.showLoading(false);
            this.showError('Erreur lors de la revérification');
        }
    }

    showReportModal() {
        document.getElementById('reportModal').style.display = 'flex';
        
        // Pré-remplir le formulaire si possible
        if (this.currentTab && this.currentTab.url) {
            const url = new URL(this.currentTab.url);
            // Logique pour suggérer le type de menace basé sur l'URL
        }
    }

    hideReportModal() {
        document.getElementById('reportModal').style.display = 'none';
        document.getElementById('reportForm').reset();
    }

    async submitThreatReport() {
        if (!this.currentTab || !this.currentTab.url) return;
        
        this.showLoading(true);
        
        try {
            const formData = new FormData(document.getElementById('reportForm'));
            const threatType = document.getElementById('threatTypeSelect').value;
            const description = document.getElementById('threatDescription').value;
            const includeScreenshot = document.getElementById('includeScreenshot').checked;
            
            const evidenceData = {
                type: threatType,
                description: description,
                includeScreenshot: includeScreenshot,
                additionalEvidence: {
                    userAgent: navigator.userAgent,
                    timestamp: new Date().toISOString(),
                    pageTitle: this.currentTab.title
                }
            };
            
            const response = await chrome.runtime.sendMessage({
                type: 'REPORT_THREAT',
                url: this.currentTab.url,
                evidence: evidenceData
            });
            
            if (response && !response.error) {
                this.showSuccess('Signalement envoyé avec succès!');
                this.hideReportModal();
                
                // Mettre à jour les statistiques
                await this.loadCommunityStats();
            } else {
                throw new Error(response.error || 'Erreur inconnue');
            }
            
        } catch (error) {
            console.error('Erreur signalement:', error);
            this.showError('Erreur lors du signalement');
        } finally {
            this.showLoading(false);
        }
    }

    async toggleProtection(enabled) {
        try {
            await chrome.storage.sync.set({ isEnabled: enabled });
            this.settings.isEnabled = enabled;
            
            // Mettre à jour l'indicateur de statut
            const statusDot = document.getElementById('statusDot');
            if (enabled) {
                statusDot.style.background = '#10b981';
            } else {
                statusDot.style.background = '#6b7280';
            }
            
            this.showSuccess(enabled ? 'Protection activée' : 'Protection désactivée');
            
        } catch (error) {
            console.error('Erreur toggle protection:', error);
            this.showError('Erreur de configuration');
        }
    }

    async toggleAutoBlock(enabled) {
        try {
            await chrome.storage.sync.set({ autoBlock: enabled });
            this.settings.autoBlock = enabled;
            
            this.showSuccess(enabled ? 'Blocage automatique activé' : 'Blocage automatique désactivé');
            
        } catch (error) {
            console.error('Erreur toggle auto-block:', error);
            this.showError('Erreur de configuration');
        }
    }

    async toggleNotifications(enabled) {
        try {
            await chrome.storage.sync.set({ notificationsEnabled: enabled });
            this.settings.notificationsEnabled = enabled;
            
            this.showSuccess(enabled ? 'Notifications activées' : 'Notifications désactivées');
            
        } catch (error) {
            console.error('Erreur toggle notifications:', error);
            this.showError('Erreur de configuration');
        }
    }

    openDashboard() {
        chrome.tabs.create({ url: 'https://dashboard.bastionzero.org' });
        window.close();
    }

    openSettings() {
        chrome.runtime.openOptionsPage();
        window.close();
    }

    openHelp() {
        chrome.tabs.create({ url: 'https://help.bastionzero.org' });
        window.close();
    }

    showLoading(show) {
        const overlay = document.getElementById('loadingOverlay');
        overlay.style.display = show ? 'flex' : 'none';
    }

    showSuccess(message) {
        this.showNotification(message, 'success');
    }

    showError(message) {
        this.showNotification(message, 'error');
    }

    showNotification(message, type = 'info') {
        // Créer une notification temporaire
        const notification = document.createElement('div');
        notification.className = `notification notification-${type}`;
        notification.textContent = message;
        notification.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            padding: 12px 16px;
            border-radius: 6px;
            color: white;
            font-size: 13px;
            font-weight: 500;
            z-index: 9999;
            animation: slideIn 0.3s ease;
            ${type === 'success' ? 'background: #10b981;' : ''}
            ${type === 'error' ? 'background: #ef4444;' : ''}
            ${type === 'info' ? 'background: #3b82f6;' : ''}
        `;
        
        document.body.appendChild(notification);
        
        // Supprimer après 3 secondes
        setTimeout(() => {
            notification.style.animation = 'slideOut 0.3s ease';
            setTimeout(() => {
                if (notification.parentNode) {
                    notification.parentNode.removeChild(notification);
                }
            }, 300);
        }, 3000);
    }

    updateUI() {
        // Mettre à jour l'interface selon l'état actuel
        if (!this.settings.isEnabled) {
            document.querySelector('.popup-container').classList.add('disabled');
        }
    }
}

// Ajouter les styles d'animation
const style = document.createElement('style');
style.textContent = `
    @keyframes slideIn {
        from { transform: translateX(100%); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
    
    @keyframes slideOut {
        from { transform: translateX(0); opacity: 1; }
        to { transform: translateX(100%); opacity: 0; }
    }
    
    .popup-container.disabled {
        opacity: 0.7;
        pointer-events: none;
    }
    
    .popup-container.disabled::after {
        content: 'Protection désactivée';
        position: absolute;
        top: 50%;
        left: 50%;
        transform: translate(-50%, -50%);
        background: rgba(0, 0, 0, 0.8);
        color: white;
        padding: 20px;
        border-radius: 8px;
        font-weight: 600;
        z-index: 1000;
    }
`;
document.head.appendChild(style);

// Initialiser l'interface popup
document.addEventListener('DOMContentLoaded', () => {
    new BastionZeroPopup();
});

