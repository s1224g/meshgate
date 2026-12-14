'use strict';
// A stand-in for the agent's Windows location check: prints the same JSON.
process.stdout.write(JSON.stringify(process.env.FAKE_LOCATION ? JSON.parse(process.env.FAKE_LOCATION)
  : { status: 'Ready, permission Granted', lat: 37.5407, lon: -77.436, accuracy: 35 }));
