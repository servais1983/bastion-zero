// Fonction pour sauvegarder les options
function save_options() {
  const protectionEnabled = document.getElementById('protectionToggle').checked;
  const autoBlockEnabled = document.getElementById('autoBlockToggle').checked;
  const notificationsEnabled = document.getElementById('notificationsToggle').checked;

  chrome.storage.sync.set({
    isEnabled: protectionEnabled,
    autoBlock: autoBlockEnabled,
    notificationsEnabled: notificationsEnabled
  }, function() {
    // Affiche un message de confirmation
    const status = document.getElementById('status');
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
    notificationsEnabled: true
  }, function(items) {
    document.getElementById('protectionToggle').checked = items.isEnabled;
    document.getElementById('autoBlockToggle').checked = items.autoBlock;
    document.getElementById('notificationsToggle').checked = items.notificationsEnabled;
  });
}

// Écouteurs d'événements
document.addEventListener('DOMContentLoaded', restore_options);
document.getElementById('save').addEventListener('click', save_options); 