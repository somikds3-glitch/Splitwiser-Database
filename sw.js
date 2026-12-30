self.addEventListener('install',e=>{self.skipWaiting();});
self.addEventListener('activate',e=>{e.waitUntil(clients.claim());});
self.addEventListener('fetch',e=>{if(e.request.mode==='navigate'){e.respondWith(fetch(e.request,{cache:'no-store'}));}});
self.addEventListener('push',function(e){e.waitUntil(self.registration.showNotification('Hisab reminder',{body:'Someone is reminding you about a balance. Open Hisab to see details.',icon:'hisab-icon.png',badge:'hisab-icon.png',data:{url:'index3.html'}}));});
self.addEventListener('notificationclick',function(e){e.notification.close();e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(function(cs){for(var i=0;i<cs.length;i++){if(cs[i].url.indexOf('index3.html')>-1)return cs[i].focus();}return clients.openWindow('index3.html');}));});
