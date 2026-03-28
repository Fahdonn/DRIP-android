package org.securedroneid.android.data;

public class DNSData {


    private final String abbr;

    private final String manufacturer;
    private final String serialNumber;
    private final String model;
    private final String status;
    private final String fqdn;

    public DNSData(String abbr) {
        this.abbr = abbr;
        this.manufacturer = "";
        this.serialNumber = "";
        this.model = "";
        this.status = "";
        this.fqdn = "";
    }

    public DNSData(String manufacturer, String serialNumber, String model, String status, String fqdn) {
        this.manufacturer = manufacturer;
        this.serialNumber = serialNumber;
        this.model = model;
        this.status = status;
        this.fqdn = fqdn;
        this.abbr = serialNumber;
    }

    public String getAbbr() { return abbr; }
    public String getManufacturer() { return manufacturer; }
    public String getSerialNumber() { return serialNumber; }
    public String getModel() { return model; }
    public String getStatus() { return status; }
    public String getFqdn() { return fqdn; }
}
