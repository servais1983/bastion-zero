// Bastion Zero - Background Service Worker
// Gestion de la protection en arrière-plan et interception des requêtes
import './config.js';

class BastionZeroBackground {
  constructor() {
    this.apiBaseUrl = BastionConfig.DEFAULT_API_BASE_URL;
    this.isEnabled = true;
    this.threatCache = new Map();
    this.pendingChecks = new Map();
    this.rateLimiter = new Map();
    
    this.initializeExtension();
    this.setupEventListeners();
  }

  async initializeExtension() {
    try {
      // Charger les paramètres utilisateur
      const settings = await chrome.storage.sync.get({
        isEnabled: true,
        protectionLevel: 'standard',
        autoBlock: true,
        shareData: true,
        notificationsEnabled: true,
        apiBaseUrl: BastionConfig.DEFAULT_API_BASE_URL
      });
      
      this.isEnabled = settings.isEnabled;
      this.apiBaseUrl = BastionConfig.normalizeApiBaseUrl(settings.apiBaseUrl);
      
      // Initialiser le cache des menaces depuis le stockage local
      const cachedThreats = await chrome.storage.local.get('threatCache');
      if (cachedThreats.threatCache) {
        this.threatCache = new Map(cachedThreats.threatCache);
      }
      
      // Programmer la synchronisation périodique
      chrome.alarms.create('syncThreats', { periodInMinutes: 15 });
      chrome.alarms.create('cleanupCache', { periodInMinutes: 60 });
      
      console.log('Bastion Zero initialisé avec succès');
    } catch (error) {
      console.error('Erreur lors de l\'initialisation:', error);
    }
  }

  setupEventListeners() {
    // Écouter les changements d'onglets
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if (changeInfo.status === 'loading' && tab.url && this.isEnabled) {
        this.checkUrlSafety(tab.url, tabId);
      }
    });

    // Écouter les requêtes web
    chrome.webRequest.onBeforeRequest.addListener(
      (details) => this.handleWebRequest(details),
      { urls: ['<all_urls>'] },
      ['requestBody']
    );

    // Écouter les alarmes
    chrome.alarms.onAlarm.addListener((alarm) => {
      switch (alarm.name) {
        case 'syncThreats':
          this.syncThreatDatabase();
          break;
        case 'cleanupCache':
          this.cleanupCache();
          break;
      }
    });

    // Écouter les commandes clavier
    chrome.commands.onCommand.addListener((command) => {
      switch (command) {
        case 'toggle_protection':
          this.toggleProtection();
          break;
        case 'report_threat':
          this.reportCurrentPageAsThreat();
          break;
      }
    });

    // Écouter les messages des content scripts
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      this.handleMessage(message, sender, sendResponse);
      return true; // Indique une réponse asynchrone
    });
  }

  async checkUrlSafety(url, tabId) {
    try {
      if (!this.isValidUrl(url)) return;

      const urlHash = await this.hashUrl(url);
      
      // Vérifier le cache local d'abord
      if (this.threatCache.has(urlHash)) {
        const cachedResult = this.threatCache.get(urlHash);
        if (Date.now() - cachedResult.timestamp < 3600000) { // 1 heure
          this.handleThreatResult(cachedResult.data, url, tabId);
          return;
        }
      }

      // Vérifier la limitation de débit
      if (this.isRateLimited(url)) {
        console.log('Requête limitée pour:', url);
        return;
      }

      // Vérifier auprès de l'API
      const threatData = await this.queryThreatAPI(url);
      
      // Mettre en cache le résultat
      this.threatCache.set(urlHash, {
        data: threatData,
        timestamp: Date.now()
      });
      
      // Sauvegarder le cache
      await this.saveThreatCache();
      
      this.handleThreatResult(threatData, url, tabId);
      
    } catch (error) {
      console.error('Erreur lors de la vérification URL:', error);
    }
  }

  async queryThreatAPI(url, pageAnalysis) {
    const requestData = {
      url: url,
      context: {
        timestamp: new Date().toISOString(),
        user_agent_hash: await this.hashString(navigator.userAgent),
        client_version: chrome.runtime.getManifest().version,
        local_analysis: pageAnalysis || {}
      }
    };

    try {
      const response = await fetch(`${this.apiBaseUrl}/check-url`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Client-Type': 'browser-extension',
          'X-Client-Version': chrome.runtime.getManifest().version
        },
        body: JSON.stringify(requestData)
      });

      if (!response.ok) {
        throw new Error(`API Error: ${response.status}`);
      }

      const result = await response.json();
      return result.data;
    } catch (error) {
      console.error('Erreur API:', error);
      // Retourner un résultat par défaut en cas d'erreur
      return {
        reputation_score: 0.5,
        threat_level: 'UNKNOWN',
        threat_types: [],
        confidence: 0.0,
        recommended_action: 'ALLOW'
      };
    }
  }

  handleThreatResult(threatData, url, tabId) {
    const { threat_level, recommended_action, confidence } = threatData;
    
    // Mettre à jour l'icône de l'extension
    this.updateExtensionIcon(threat_level, tabId);
    
    // Gérer les actions selon le niveau de menace
    switch (threat_level) {
      case 'HIGH':
      case 'CRITICAL':
        if (recommended_action === 'BLOCK') {
          this.blockPage(url, tabId, threatData);
        } else {
          this.showWarning(url, tabId, threatData);
        }
        break;
      case 'MEDIUM':
        this.showCaution(url, tabId, threatData);
        break;
      case 'LOW':
      default:
        // Page sûre, aucune action nécessaire
        break;
    }
    
    // Enregistrer l'événement pour les statistiques
    this.logSecurityEvent(url, threatData);
  }

  async blockPage(url, tabId, threatData) {
    try {
      const settings = await chrome.storage.sync.get('autoBlock');
      
      if (settings.autoBlock) {
        // Rediriger vers la page de blocage
        const blockUrl = chrome.runtime.getURL('blocked.html') + 
          `?url=${encodeURIComponent(url)}&threat=${encodeURIComponent(JSON.stringify(threatData))}`;
        
        chrome.tabs.update(tabId, { url: blockUrl });
        
        // Afficher une notification
        this.showNotification('Menace bloquée', 
          `Site dangereux bloqué: ${new URL(url).hostname}`, 'warning');
      } else {
        this.showWarning(url, tabId, threatData);
      }
    } catch (error) {
      console.error('Erreur lors du blocage:', error);
    }
  }

  async showWarning(url, tabId, threatData) {
    // Injecter un script d'avertissement dans la page
    try {
      await chrome.scripting.executeScript({
        target: { tabId: tabId },
        func: this.injectWarningBanner,
        args: [threatData]
      });
    } catch (error) {
      console.error('Erreur injection avertissement:', error);
    }
  }

  injectWarningBanner(threatData) {
    // Cette fonction s'exécute dans le contexte de la page
    if (document.getElementById('bastion-zero-warning')) return;
    
    const banner = document.createElement('div');
    banner.id = 'bastion-zero-warning';
    banner.style.cssText = `
      position: fixed;
      top: 0;
      left: 0;
      right: 0;
      background: linear-gradient(135deg, #ff4444, #cc0000);
      color: white;
      padding: 15px;
      text-align: center;
      font-family: Arial, sans-serif;
      font-size: 14px;
      font-weight: bold;
      z-index: 999999;
      box-shadow: 0 2px 10px rgba(0,0,0,0.3);
      border-bottom: 3px solid #990000;
    `;
    
    banner.innerHTML = `
      <div style="max-width: 1200px; margin: 0 auto; display: flex; align-items: center; justify-content: space-between;">
        <div style="display: flex; align-items: center;">
          <span style="font-size: 18px; margin-right: 10px;">⚠️</span>
          <span>ATTENTION: Ce site a été identifié comme potentiellement dangereux par Bastion Zero</span>
        </div>
        <button onclick="this.parentElement.parentElement.remove()" 
                style="background: rgba(255,255,255,0.2); border: 1px solid white; color: white; padding: 5px 10px; cursor: pointer; border-radius: 3px;">
          ✕
        </button>
      </div>
    `;
    
    document.body.insertBefore(banner, document.body.firstChild);
    
    // Ajuster le padding du body pour compenser la bannière
    document.body.style.paddingTop = (document.body.style.paddingTop || '0px').replace(/\d+/, 
      (match) => (parseInt(match) + 60).toString());
  }

  updateExtensionIcon(threatLevel, tabId) {
    let iconPath, badgeText, badgeColor;
    
    switch (threatLevel) {
      case 'CRITICAL':
        iconPath = 'icons/icon-critical';
        badgeText = '!';
        badgeColor = '#ff0000';
        break;
      case 'HIGH':
        iconPath = 'icons/icon-high';
        badgeText = '⚠';
        badgeColor = '#ff6600';
        break;
      case 'MEDIUM':
        iconPath = 'icons/icon-medium';
        badgeText = '?';
        badgeColor = '#ffaa00';
        break;
      case 'LOW':
        iconPath = 'icons/icon-safe';
        badgeText = '';
        badgeColor = '#00aa00';
        break;
      default:
        iconPath = 'icons/icon';
        badgeText = '';
        badgeColor = '#666666';
    }
    
    chrome.action.setIcon({
      tabId: tabId,
      path: {
        16: `${iconPath}16.png`,
        32: `${iconPath}32.png`,
        48: `${iconPath}48.png`,
        128: `${iconPath}128.png`
      }
    });
    
    chrome.action.setBadgeText({ tabId: tabId, text: badgeText });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: badgeColor });
  }

  async reportThreat(url, evidenceData) {
    try {
      const reportData = {
        threat_data: {
          type: evidenceData.type || 'user_report',
          url: url,
          content_hash: evidenceData.contentHash,
          screenshot_hash: evidenceData.screenshotHash,
          detection_method: 'user_report',
          confidence: 0.8
        },
        context: {
          client_version: chrome.runtime.getManifest().version,
          detection_timestamp: new Date().toISOString(),
          user_action: 'manual_report',
          additional_evidence: evidenceData.additionalEvidence || {}
        },
        anonymization: {
          user_id_hash: await this.getAnonymousUserId(),
          session_token: await this.getSessionToken(),
          geographic_region: 'AUTO_DETECT'
        }
      };

      const response = await fetch(`${this.apiBaseUrl}/report-threat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Client-Type': 'browser-extension',
          'X-Client-Version': chrome.runtime.getManifest().version
        },
        body: JSON.stringify(reportData)
      });

      if (response.ok) {
        const result = await response.json();
        this.showNotification('Menace signalée', 
          'Merci pour votre contribution à la sécurité collective!', 'success');
        return result;
      } else {
        throw new Error(`Erreur de signalement: ${response.status}`);
      }
    } catch (error) {
      console.error('Erreur lors du signalement:', error);
      this.showNotification('Erreur', 
        'Impossible de signaler la menace. Veuillez réessayer.', 'error');
    }
  }

  // Méthodes utilitaires
  isValidUrl(url) {
    try {
      const urlObj = new URL(url);
      return ['http:', 'https:'].includes(urlObj.protocol);
    } catch {
      return false;
    }
  }

  async hashUrl(url) {
    return await this.hashString(new URL(url).hostname.toLowerCase());
  }

  async hashString(str) {
    const encoder = new TextEncoder();
    const data = encoder.encode(str);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  }

  isRateLimited(url) {
    const hostname = new URL(url).hostname;
    const now = Date.now();
    const limit = this.rateLimiter.get(hostname);
    
    if (!limit || now - limit > 5000) { // 5 secondes entre les requêtes
      this.rateLimiter.set(hostname, now);
      return false;
    }
    return true;
  }

  async saveThreatCache() {
    try {
      await chrome.storage.local.set({
        threatCache: Array.from(this.threatCache.entries())
      });
    } catch (error) {
      console.error('Erreur sauvegarde cache:', error);
    }
  }

  cleanupCache() {
    const now = Date.now();
    const maxAge = 24 * 60 * 60 * 1000; // 24 heures
    
    for (const [key, value] of this.threatCache.entries()) {
      if (now - value.timestamp > maxAge) {
        this.threatCache.delete(key);
      }
    }
    
    this.saveThreatCache();
  }

  async showNotification(title, message, type = 'info') {
    const settings = await chrome.storage.sync.get('notificationsEnabled');
    if (!settings.notificationsEnabled) return;
    
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'icons/icon48.png',
      title: title,
      message: message
    });
  }

  async getAnonymousUserId() {
    let userId = await chrome.storage.local.get('anonymousUserId');
    if (!userId.anonymousUserId) {
      userId.anonymousUserId = await this.hashString(crypto.randomUUID());
      await chrome.storage.local.set(userId);
    }
    return userId.anonymousUserId;
  }

  async getSessionToken() {
    // Générer un token de session anonyme
    return await this.hashString(Date.now().toString() + crypto.randomUUID());
  }

  handleMessage(message, sender, sendResponse) {
    switch (message.type) {
      case 'GET_PAGE_STATUS':
        this.getPageStatus(sender.tab.id).then(sendResponse);
        break;
      case 'REPORT_THREAT':
        this.reportThreat(message.url, message.evidence).then(sendResponse);
        break;
      case 'REPORT_FALSE_POSITIVE':
        // On appelle une fonction dédiée pour plus de clarté
        this.handleFalsePositiveReport(message.url).then(sendResponse);
        break;
      case 'GET_SETTINGS':
        chrome.storage.sync.get().then(sendResponse);
        break;
      default:
        sendResponse({ error: 'Type de message inconnu' });
    }
  }

  async getPageStatus(tabId) {
    try {
      const tab = await chrome.tabs.get(tabId);
      if (!tab.url) return { status: 'unknown' };
      
      const urlHash = await this.hashUrl(tab.url);
      const cached = this.threatCache.get(urlHash);
      
      if (cached) {
        return {
          status: 'checked',
          threatLevel: cached.data.threat_level,
          confidence: cached.data.confidence,
          lastChecked: new Date(cached.timestamp).toISOString()
        };
      }
      
      return { status: 'unchecked' };
    } catch (error) {
      return { status: 'error', error: error.message };
    }
  }

  async handleFalsePositiveReport(url) {
    console.log(`Contestation reçue pour l'URL : ${url}`);
    const evidenceData = {
        type: 'false_positive_report',
        description: 'Contestation de blocage par l\'utilisateur.',
    };
    return this.reportThreat(url, evidenceData);
  }

  async syncThreatDatabase() {
    try {
      console.log('Synchronisation de la base de données des menaces...');
      const response = await fetch(`${this.apiBaseUrl}/threat-feed?limit=500`, {
        headers: {
          'X-Client-Type': 'browser-extension',
          'X-Client-Version': chrome.runtime.getManifest().version
        }
      });

      if (!response.ok) {
        throw new Error(`Erreur API threat-feed: ${response.status}`);
      }

      const result = await response.json();
      const threats = result?.data?.threats ?? [];

      // Mettre à jour le cache local avec les menaces connues
      for (const threat of threats) {
        for (const url of (threat.indicators?.urls ?? [])) {
          try {
            const urlHash = await this.hashUrl(url);
            this.threatCache.set(urlHash, {
              data: {
                threat_level: threat.severity === 'high' ? 'HIGH' : 'MEDIUM',
                confidence: threat.confidence_metrics?.overall_confidence ?? 0.7,
                threat_types: [threat.type],
                recommended_action: threat.severity === 'high' ? 'BLOCK' : 'WARN',
                reputation_score: 1 - (threat.confidence_metrics?.overall_confidence ?? 0.7)
              },
              timestamp: Date.now()
            });
          } catch (e) {
            // URL invalide, ignorer
          }
        }
      }

      await this.saveThreatCache();
      console.log(`Synchronisation terminée: ${threats.length} menaces chargées`);
    } catch (error) {
      console.error('Erreur lors de la synchronisation:', error);
    }
  }

  async toggleProtection() {
    try {
      this.isEnabled = !this.isEnabled;
      await chrome.storage.sync.set({ isEnabled: this.isEnabled });

      // Mettre à jour l'icône de toutes les fenêtres
      chrome.action.setIcon({
        path: {
          16: this.isEnabled ? 'icons/icon16.png' : 'icons/icon-disabled16.png',
          48: this.isEnabled ? 'icons/icon48.png' : 'icons/icon-disabled48.png',
          128: this.isEnabled ? 'icons/icon128.png' : 'icons/icon-disabled128.png'
        }
      });

      const label = this.isEnabled ? 'Protection activée' : 'Protection désactivée';
      this.showNotification('Bastion Zero', label);
      console.log(label);
    } catch (error) {
      console.error('Erreur lors du toggle de protection:', error);
    }
  }

  async reportCurrentPageAsThreat() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.url || !this.isValidUrl(tab.url)) {
        console.log('Aucune URL valide sur l\'onglet actif');
        return;
      }
      await this.reportThreat(tab.url, {
        type: 'user_report',
        description: 'Signalement manuel depuis le raccourci clavier.',
        additionalEvidence: { pageTitle: tab.title }
      });
    } catch (error) {
      console.error('Erreur lors du signalement de la page courante:', error);
    }
  }
}

// Initialiser l'extension
const bastionZero = new BastionZeroBackground();

