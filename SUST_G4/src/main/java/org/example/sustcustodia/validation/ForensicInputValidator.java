package org.example.sustcustodia.validation;

import java.text.Normalizer;

import org.example.sustcustodia.custody.CustodyAction;
import org.example.sustcustodia.custody.CustodyEventCommand;
import org.example.sustcustodia.evidence.EvidenceRegistrationRequest;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.springframework.stereotype.Component;

@Component
public class ForensicInputValidator {

    public void validateEvidenceRegistration(EvidenceRegistrationRequest request) {
        if (request == null) {
            throw new ForensicValidationException("La solicitud de registro es obligatoria");
        }
        requireText(request.name(), "El nombre de la evidencia");
        requireText(request.originalFilename(), "El nombre original del archivo");
        requireText(request.mimeType(), "El tipo MIME");
        requireNfc(request.description(), "La descripción");
        if (request.content() == null) {
            throw new ForensicValidationException("El contenido del archivo es obligatorio");
        }
        requireText(request.registeredByUserId(), "El usuario registrador");
    }

    public void validateCustodyEvent(String evidenceId, CustodyEventCommand command) {
        requireText(evidenceId, "El identificador de evidencia");
        if (command == null || command.action() == null) {
            throw new ForensicValidationException("La acción de custodia es obligatoria");
        }
        requireText(command.reason(), "El motivo");
        requireText(command.recordedByUserId(), "El usuario que registra");

        boolean hasDeliverer = command.deliveredByUserId() != null;
        boolean hasReceiver = command.receivedByUserId() != null;
        boolean validParticipants = switch (command.action()) {
            case RECEPCION -> !hasDeliverer && hasReceiver;
            case ENTREGA -> hasDeliverer && !hasReceiver;
            case TRANSFERENCIA -> hasDeliverer && hasReceiver;
        };
        if (!validParticipants) {
            throw new ForensicValidationException(
                "Los participantes no corresponden a la acción " + command.action()
            );
        }
        if (hasDeliverer) {
            requireText(command.deliveredByUserId(), "El custodio que entrega");
        }
        if (hasReceiver) {
            requireText(command.receivedByUserId(), "El custodio que recibe");
        }
    }

    private void requireText(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new ForensicValidationException(fieldName + " es obligatorio");
        }
        requireNfc(value, fieldName);
    }

    private void requireNfc(String value, String fieldName) {
        if (value != null && !Normalizer.isNormalized(value, Normalizer.Form.NFC)) {
            throw new ForensicValidationException(fieldName + " debe estar normalizado en NFC");
        }
    }
}
