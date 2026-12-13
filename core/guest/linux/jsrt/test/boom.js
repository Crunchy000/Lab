// A tenant whose module throws as it loads (guest/jsrt-registry.sh): its
// layer ends before it freezes, and the registry refuses it for a while.
throw new Error("tenant boom fails its setup, as asked");
