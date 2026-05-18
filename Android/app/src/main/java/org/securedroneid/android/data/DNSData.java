package org.securedroneid.android.data;

public class DNSData {
    private final String abbr;
    private final String manufacturer;
    private final String serialNumber;
    private final String model;
    private final String status;
    private final String fqdn;
    private final String publicKey;
    private final boolean dnssecValid;
    private final boolean hashValid;

    public DNSData(String abbr) {
        this.abbr         = abbr;
        this.manufacturer = "";
        this.serialNumber = "";
        this.model        = "";
        this.status       = "";
        this.fqdn         = "";
        this.publicKey    = "";
        this.dnssecValid  = false;
        this.hashValid    = false;
    }

    // Constructeur sans hashValid — conservé pour compatibilité
    public DNSData(String manufacturer, String serialNumber, String model,
                   String status, String fqdn, String publicKey, boolean dnssecValid) {
        this(manufacturer, serialNumber, model, status, fqdn, publicKey, dnssecValid, false);
    }

    // Constructeur complet
    public DNSData(String manufacturer, String serialNumber, String model,
                   String status, String fqdn, String publicKey,
                   boolean dnssecValid, boolean hashValid) {
        this.manufacturer = manufacturer;
        this.serialNumber = serialNumber;
        this.model        = model;
        this.status       = status;
        this.fqdn         = fqdn;
        this.publicKey    = publicKey;
        this.dnssecValid  = dnssecValid;
        this.hashValid    = hashValid;  // ← assigné
        this.abbr         = serialNumber;
    }

    public String  getAbbr()          { return abbr; }
    public String  getManufacturer()  { return manufacturer; }
    public String  getSerialNumber()  { return serialNumber; }
    public String  getModel()         { return model; }
    public String  getStatus()        { return status; }
    public String  getFqdn()          { return fqdn; }
    public String  getPublicKey()     { return publicKey; }
    public boolean isDnssecValid()    { return dnssecValid; }
    public boolean isHashValid()      { return hashValid; }
}