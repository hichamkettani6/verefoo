package it.polito.verefoo.resilience;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import javax.xml.XMLConstants;
import javax.xml.bind.JAXBContext;
import javax.xml.bind.Marshaller;
import javax.xml.bind.Unmarshaller;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Schema;

import it.polito.verefoo.VerefooSerializer;
import it.polito.verefoo.jaxb.*;

public class ResilienceMain {
	public static void main(String[] args) throws Exception {
		if (args.length < 1) {
			System.err.println("Usage: ResilienceMain input.xml [output.xml]");
			System.exit(2);
		}
		JAXBContext jc = JAXBContext.newInstance("it.polito.verefoo.jaxb");
		Unmarshaller u = jc.createUnmarshaller();
		SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
		Schema schema = sf.newSchema(new File("./xsd/nfvSchema.xsd"));
		u.setSchema(schema);
		NFV nfv = (NFV) u.unmarshal(new FileInputStream(args[0]));
		ResilienceConfig rc = ResilienceConfig.fromNFV(nfv);
		long t0 = System.currentTimeMillis();
		VerefooSerializer s = new VerefooSerializer(nfv, "MF", rc);
		long t1 = System.currentTimeMillis();
		System.out.println(s.isSat() ? "SAT" : "UNSAT");
		System.out.println("time: " + (t1 - t0) + " ms");
		if (s.getResilienceReport() != null)
			System.out.println(s.getResilienceReport());
		if (args.length > 1 && s.isSat()) {
			Marshaller m = jc.createMarshaller();
			m.setProperty(Marshaller.JAXB_FORMATTED_OUTPUT, Boolean.TRUE);
			m.marshal(s.getResult(), new FileOutputStream(args[1]));
			System.out.println("configuration written to " + args[1]);
		}
		System.exit(s.isSat() ? 0 : 1);
	}
}
