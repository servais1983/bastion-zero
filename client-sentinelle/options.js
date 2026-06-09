// Fonction pour sauvegarder les options
function save_options() {
  const protectionEnabled = document.getElementById('protectionToggle').checked;
  const autoBlockEnabled = document.getElementById('autoBlockToggle').checked;
  const notificationsEnabled = document.getElementById('notificationsToggle').checked;
  const status = document.getElementById('status');
  let apiBaseUrl;

  try {
    apiBaseUrl = BastionConfig.normalizeApiBaseUrl(document.getElementById('apiBaseUrl').value);
  } catch (error) {
    status.textContent = error.message;
    return;
  }

  chrome.storage.sync.set({
    isEnabled: protectionEnabled,
    autoBlock: autoBlockEnabled,
    notificationsEnabled: notificationsEnabled,
    apiBaseUrl
  }, function() {
    status.textContent = 'Paramètres enregistrés.';
    status.style.display = 'block';
    setTimeout(function() {
      status.textContent = '';
      status.style.display = 'none';
    }, 1500);
  });
}

// Fonction pour charger les options enregistrées
function restore_options() {
  chrome.storage.sync.get({
    isEnabled: true,
    autoBlock: true,
    notificationsEnabled: true,
    apiBaseUrl: BastionConfig.DEFAULT_API_BASE_URL
  }, function(items) {
    document.getElementById('protectionToggle').checked = items.isEnabled;
    document.getElementById('autoBlockToggle').checked = items.autoBlock;
    document.getElementById('notificationsToggle').checked = items.notificationsEnabled;
    document.getElementById('apiBaseUrl').value = items.apiBaseUrl;
  });
}

// Écouteurs d'événements
document.addEventListener('DOMContentLoaded', restore_options);
document.getElementById('save').addEventListener('click', save_options);
