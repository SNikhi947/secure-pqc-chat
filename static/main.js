setInterval(() => {
    fetch('/fetch_messages/1')
      .then(r => r.json())
      .then(d => console.log(d));
}, 2000);
// Polling for new messages every 2 seconds
setInterval(() => {
    fetch('/fetch_messages/1')
      .then(r => r.json())
      .then(d => {
          // I added a check so it doesn't spam your console if there's no data
          if(d && d.length > 0) {
              console.log("New Encrypted Packet Received:", d);
          }
      })
      .catch(err => console.error("Connection Interrupted:", err));
}, 2000);